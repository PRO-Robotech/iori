//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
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

func TestDatabasePublicationActivationDirectoryMTLS(t *testing.T) {
	f := newNativeProviderSourceFixture(t)
	sessions, err := newActiveDatabaseWriterSessions(f.session.Scope.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	sessions.activation = &assignmentDatabasePublicationActivation{}
	cfg, transport, metadata, _, _ := publicationDirectoryTLS(t, f, sessions)
	cfg.PublicationPeer.Address = fenceproof.Address{}
	cfg.PublicationPeer.UseActiveAssignment = true
	server, err := OpenNativeDatabaseInstallationDirectory(cfg)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := assignmentAdmissionProviderTestServe(t, server).URL
	transport.Origin, metadata.Origin = endpoint, endpoint
	transport.PeerSPKISHA256 = sha256.Sum256(server.TLSConfig.Certificates[0].Leaf.RawSubjectPublicKeyInfo)
	path := kindidentity.BaoDatabasePublicationActivationPath
	publisher, wrongPeer := publicationRawClient(t, transport, path), publicationRawClient(t, metadata, path)
	submit, err := kindidentity.NewBaoDatabasePublicationActivationClient(f.session.Scope, transport)
	if err != nil {
		t.Fatal(err)
	}

	base := publicationDirectoryObservation(f)
	key := base.Publication.Key
	var calls atomic.Int32
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	register := func() func() {
		t.Helper()
		release, err := sessions.registerWriter(ctx, f.session, func(_ context.Context, asked dborderowner.Key) (dborderbridge.NativePublicationObservation, error) {
			if asked != key {
				return dborderbridge.NativePublicationObservation{}, dborderowner.ErrNotFound
			}
			current := base
			current.ObservedAt = time.Now().UTC()
			current.ValidUntil = current.ObservedAt.Add(2 * time.Second)
			return current, nil
		}, func(ctx context.Context, receipt kindidentity.BaoDatabasePublicationReceipt, read OpenBaoPublicationAuthorityRead) error {
			current, err := read(ctx, receipt.Key)
			if err != nil || current.Publication != base.Publication || current.Assignment.WriterSessionID != receipt.Assignment.WriterSessionID {
				return dborderowner.ErrUnavailable
			}
			calls.Add(1)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(release)
		return release
	}
	withdraw := register()
	current, err := sessions.confirmPublication(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	receipt := publicationActivationWireReceipt(current)
	packet := kindidentity.BaoDatabasePublicationActivationRequest{Version: 1, Nonce: uuid.NewString(), Receipt: receipt}
	assertStatus := func(packet kindidentity.BaoDatabasePublicationActivationRequest, want int) {
		t.Helper()
		raw, code, err := publisher.PostStatus(ctx, directoryWireJSON(t, packet))
		if err != nil || code != want || len(raw) != 0 {
			t.Fatalf("want blank HTTP %d, got %d with %v", want, code, err)
		}
	}
	raw := directoryWireJSON(t, packet)
	if _, code, err := wrongPeer.PostStatus(ctx, raw); err != nil || code != http.StatusForbidden {
		t.Fatalf("metadata peer reached activation: %d, %v", code, err)
	}
	extra := append(bytes.Clone(raw[:len(raw)-1]), []byte(`,"extra":true}`)...)
	if _, code, err := publisher.PostStatus(ctx, extra); err != nil || code != http.StatusBadRequest {
		t.Fatalf("activation accepted an extra field: %d, %v", code, err)
	}
	foreign := packet
	foreign.Receipt.Key.Scope.Address.EnvironmentID = "ien-00000000000000099"
	assertStatus(foreign, http.StatusForbidden)
	foreign.Receipt.Assignment.Scope = foreign.Receipt.Key.Scope
	foreign.Receipt.Metadata.Enrollment.Enrollment.Read.Scope = foreign.Receipt.Key.Scope
	foreign.Receipt.Data.Pin.Scope = foreign.Receipt.Key.Scope
	assertStatus(foreign, http.StatusServiceUnavailable)
	if calls.Load() != 0 {
		t.Fatal("unauthorized request reached the active writer")
	}
	for range 2 {
		if err := submit(ctx, receipt); err != nil {
			t.Fatalf("exact activation returned %v", err)
		}
	}
	withdraw()
	assertStatus(packet, http.StatusServiceUnavailable)
	register()
	assertStatus(packet, http.StatusForbidden)
	if calls.Load() != 2 {
		t.Fatal("old writer receipt reached the replacement activation")
	}
}

func TestDatabasePublicationActivationCancelsWhileWriterWithdraws(t *testing.T) {
	f := newNativeProviderSourceFixture(t)
	sessions, err := newActiveDatabaseWriterSessions(f.session.Scope.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	base := publicationDirectoryObservation(f)
	started, withdrawn, acknowledged := make(chan struct{}), make(chan struct{}), make(chan struct{})
	release, err := sessions.registerWriter(ctx, f.session, func(context.Context, dborderowner.Key) (dborderbridge.NativePublicationObservation, error) {
		current := base
		current.ObservedAt = time.Now().UTC()
		current.ValidUntil = current.ObservedAt.Add(2 * time.Second)
		return current, nil
	}, func(read context.Context, _ kindidentity.BaoDatabasePublicationReceipt, _ OpenBaoPublicationAuthorityRead) error {
		close(started)
		<-read.Done()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	fact, err := sessions.confirmPublication(ctx, base.Publication.Key)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		result <- sessions.activatePublication(ctx, publicationActivationWireReceipt(fact), func(context.Context) error {
			close(acknowledged)
			return nil
		})
	}()
	waitDatabaseOrderRuntime(t, ctx, started)
	go func() {
		release()
		close(withdrawn)
	}()
	waitDatabaseOrderRuntime(t, ctx, withdrawn)
	select {
	case err := <-result:
		if !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("withdrawal returned %v", err)
		}
	case <-ctx.Done():
		t.Fatal("activation did not return on writer withdrawal")
	}
	select {
	case <-acknowledged:
		t.Fatal("acknowledged activation after withdrawal")
	default:
	}
}

func publicationActivationWireReceipt(current kindidentity.BaoDatabaseDataPKIConfirmation) kindidentity.BaoDatabasePublicationReceipt {
	key := current.Publication.Key
	return kindidentity.BaoDatabasePublicationReceipt{Key: key, SourceDigest: current.Publication.SourceDigest, Assignment: current.Assignment,
		Metadata: dborderowner.OpenBaoBindingFenceRequest{Generation: current.Assignment.EnrollmentGeneration,
			Enrollment: dborderowner.OpenBaoBindingFenceEnrollment{
				Enrollment: dborderowner.OpenBaoBindingIssuerEnrollment{Read: dborderowner.OpenBaoBindingRead{Scope: key.Scope}},
			}},
		Data: dborderowner.OpenBaoDatabaseDataFenceRequest{Pin: dborderowner.OpenBaoDatabaseDataFencePin{Scope: key.Scope}},
	}
}
