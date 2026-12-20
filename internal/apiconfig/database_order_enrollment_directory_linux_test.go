//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

func TestDatabasePreWriterDirectoryMTLS(t *testing.T) {
	f := newNativeProviderSourceFixture(t)
	sessions, err := newActiveDatabaseWriterSessions(f.session.Scope.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	base := publicationDirectoryObservation(f)
	scope := base.Publication.Key.Scope
	first := dborderbridge.ConfirmedScopeEnrollment{}
	first.Binding = dborderbridge.InstallationScopeBinding{Scope: scope, Generation: base.AssignmentGeneration, Revision: base.AssignmentRevision,
		ServiceAccountID: base.WorkloadServiceAccountID, ClientID: base.WorkloadClientID, ExpiresAt: time.Now().Add(time.Minute)}
	first.Approval.Generation = base.WALGeneration
	first.Enrollment.Scope = scope
	generation := uuid.NewString()
	var reads atomic.Int32
	var deny, block, removed atomic.Bool
	begin, release := make(chan struct{}, 1), make(chan struct{})
	var closeGate atomic.Bool
	unblock := func() {
		if closeGate.CompareAndSwap(false, true) {
			close(release)
		}
	}
	defer unblock()
	sessions.enrollments = &databaseEnrollmentDirectory{
		targetID: base.AssignmentID,
		loadKeys: func(_ context.Context, e dborderbridge.ConfirmedScopeEnrollment) ([]dborderowner.Key, error) {
			if removed.Load() {
				return nil, nil
			}
			return []dborderowner.Key{{Scope: e.Binding.Scope, RequestID: "primary"}}, nil
		},
		confirm: func(ctx context.Context, e dborderbridge.ConfirmedScopeEnrollment) (string, error) {
			reads.Add(1)
			if block.Load() {
				begin <- struct{}{}
				select {
				case <-ctx.Done():
					return "", ctx.Err()
				case <-release:
				}
			}
			if deny.Load() || e.Approval != first.Approval {
				return "", dborderowner.ErrDenied
			}
			return generation, nil
		},
	}
	receipt := databaseEnrollmentReportAt(t, scope, generation)
	var observations atomic.Int32
	sessions.enrollments.reports, err = NewDatabaseEnrollmentReports(scope.InstallationID,
		func(ctx context.Context, selected dborderowner.Scope, gen string) (DatabaseEnrollmentReportReadback, error) {
			observations.Add(1)
			next := receipt
			var err error
			next.Assignment, err = sessions.enrollments.confirmCurrent(ctx, selected, gen)
			return next, err
		})
	if err != nil {
		t.Fatal(err)
	}
	cfg, transport, metadata, _, _ := publicationDirectoryTLS(t, f, sessions)
	cfg.PublicationPeer.UseActiveAssignment = true
	cfg.PublicationPeer.Address = fenceproof.Address{}
	server, err := OpenNativeDatabaseInstallationDirectory(cfg)
	if err != nil {
		t.Fatal(err)
	}
	transport.Origin = assignmentAdmissionProviderTestServe(t, server).URL
	metadata.Origin = transport.Origin
	transport.PeerSPKISHA256 = sha256.Sum256(server.TLSConfig.Certificates[0].Leaf.RawSubjectPublicKeyInfo)
	work, err := kindidentity.NewBaoDatabaseControllerWorkClient(scope.InstallationID, transport)
	if err != nil {
		t.Fatal(err)
	}
	confirm, err := kindidentity.NewBaoDatabaseEnrollmentConfirmationClient(scope.InstallationID, transport)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := work(ctx); err != nil || got != nil {
		t.Fatalf("idle directory returned work: %v", err)
	}
	if err := sessions.enrollments.remember(ctx, first); err != nil {
		t.Fatal(err)
	}
	item, err := work(ctx)
	if err != nil || item == nil || item.EnrollmentGeneration != generation || item.Scope != scope ||
		len(item.PublicationKeys) != 1 || item.PublicationKeys[0] != base.Publication.Key {
		t.Fatalf("wrong first work item: %+v, %v", item, err)
	}
	fact, err := confirm(ctx, scope, generation)
	if err != nil || fact.AssignmentID != base.AssignmentID || fact.AssignmentRevision != base.AssignmentRevision ||
		fact.AssignmentGeneration != base.AssignmentGeneration || fact.WALGeneration != base.WALGeneration ||
		fact.WorkloadServiceAccountID != base.WorkloadServiceAccountID || fact.WorkloadClientID != base.WorkloadClientID ||
		fact.WriterSessionID != "" || reads.Load() != 2 {
		t.Fatalf("failed to freshly confirm a pre-writer assignment: %+v, %v", fact, err)
	}
	submit, err := kindidentity.NewBaoDatabaseEnrollmentReportClient(scope, transport,
		receipt.OpenBaoServerSPKISHA256, receipt.IssuerSPKISHA256, confirm)
	if err != nil {
		t.Fatal(err)
	}
	if err := submit(ctx, receipt.Receipt); err != nil || observations.Load() != 1 {
		t.Fatalf("active OpenBao enrollment was not acknowledged: %v", err)
	}
	if _, err := sessions.enrollments.reports.Read(ctx, scope, generation); err != nil || observations.Load() != 2 {
		t.Fatalf("writer failed to recheck a reported enrollment: %v", err)
	}
	changed := receipt.Receipt
	changed.NamespaceID = "unconfirmed"
	if err := submit(ctx, changed); err == nil || observations.Load() != 3 {
		t.Fatal("directory accepted changed OpenBao evidence")
	}
	denied := func(s dborderowner.Scope, g string) {
		t.Helper()
		if got, err := confirm(ctx, s, g); !errors.Is(err, dborderowner.ErrUnavailable) || got != (kindidentity.DatabaseEnrollmentConfirmation{}) {
			t.Fatalf("unavailable enrollment returned %+v, %v", got, err)
		}
	}
	denied(scope, uuid.NewString())
	other := first
	other.Binding.Scope.Address.EnvironmentID = "ien-00000000000000099"
	other.Enrollment.Scope = other.Binding.Scope
	denied(other.Binding.Scope, generation)
	deny.Store(true)
	denied(scope, generation)
	if item, err := work(ctx); err == nil || item != nil {
		t.Fatal("failed WAL probe exposed work")
	}
	deny.Store(false)
	wire := kindidentity.BaoDatabaseControllerWorkRequest{Version: 1, InstallationID: scope.InstallationID, Nonce: uuid.NewString()}
	path := kindidentity.BaoDatabaseControllerWorkPath
	raw := directoryWireJSON(t, wire)
	if body, status, err := publicationRawClient(t, metadata, path).PostStatus(ctx, raw); err != nil || status != http.StatusForbidden || len(body) > 0 {
		t.Fatalf("metadata peer read controller work: %v %d", err, status)
	}
	client := publicationRawClient(t, transport, path)
	if body, status, err := client.PostStatus(ctx, append(raw, ' ')); err != nil || status != http.StatusBadRequest || len(body) > 0 {
		t.Fatalf("accepted noncanonical work request: %v %d", err, status)
	}
	wire.InstallationID = "other-installation"
	if body, status, err := client.PostStatus(ctx, directoryWireJSON(t, wire)); err != nil || status != http.StatusForbidden || len(body) > 0 {
		t.Fatalf("work escaped installation: %v %d", err, status)
	}
	reportPath := kindidentity.BaoDatabaseEnrollmentReportPath
	untrusted := databaseEnrollmentReportTestRequest(receipt)
	untrusted.Assignment = fact
	body := directoryWireJSON(t, untrusted)
	if out, status, err := publicationRawClient(t, metadata, reportPath).PostStatus(ctx, body); err != nil || status != http.StatusForbidden || len(out) > 0 {
		t.Fatalf("metadata peer could submit a report: %v %d", err, status)
	}
	reportClient := publicationRawClient(t, transport, reportPath)
	if out, status, err := reportClient.PostStatus(ctx, append(body, ' ')); err != nil || status != http.StatusBadRequest || len(out) > 0 {
		t.Fatalf("accepted noncanonical report: %v %d", err, status)
	}
	foreign := scope
	foreign.InstallationID = "other"
	forged := databaseEnrollmentReportTestRequest(databaseEnrollmentReportAt(t, foreign, generation))
	if out, status, err := reportClient.PostStatus(ctx, directoryWireJSON(t, forged)); err != nil || status != http.StatusForbidden || len(out) > 0 {
		t.Fatalf("report escaped installation: %v %d", err, status)
	}
	if observations.Load() != 3 {
		t.Fatal("an unauthorized request reached the OpenBao reader")
	}
	if err := sessions.enrollments.remember(ctx, other); err != nil {
		t.Fatal(err)
	}
	for _, want := range []dborderowner.Scope{scope, other.Binding.Scope, scope} {
		if item, err := work(ctx); err != nil || item == nil || item.Scope != want {
			t.Fatalf("work starved an active assignment: %v", err)
		}
	}

	block.Store(true)
	result := make(chan error, 1)
	go func() { _, err := confirm(ctx, scope, generation); result <- err }()
	select {
	case <-begin:
	case <-time.After(2 * time.Second):
		t.Fatal("confirmation did not reach SQL")
	}
	removed.Store(true)
	if err := sessions.enrollments.remember(ctx, first); err != nil {
		t.Fatal(err)
	}
	unblock()
	if err := <-result; !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("stale scope survived withdrawal: %v", err)
	}
	block.Store(false)
	denied(scope, generation)
}
