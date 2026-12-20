//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestLocalInitialDatabaseBindingRequiresReportAndActiveWriter(t *testing.T) {
	report := newKubernetesReportFixture(t)
	report.reportCurrent()
	r := report.readback.Receipt
	sessions := report.owner.workload.databaseWriterSessions
	sessions.enrollments = report.owner.workload.databaseEnrollments
	binding := report.owner.session.Binding
	f := newNativeProviderSourceFixture(t)
	f.session.Scope = r.Scope
	f.session.Vault = vaultkv.Endpoint{Origin: databaseOpenBaoOrigin, Namespace: r.Namespace, KVMount: r.BindingMount, AuthMode: vaultkv.AuthProtectedOAuth}
	f.session.TargetID = sessions.enrollments.targetID
	p := publicationDirectoryObservation(f).Publication
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	sourceDigest := "sha256:" + strings.Repeat("a", 64)
	accepted := dborderowner.AcceptedOrder{Admission: dborderowner.Admission{
		Key: p.Key, AttemptID: uuid.NewString(), DecisionID: uuid.NewString(), Class: spec.DatabaseClassPostgresSmall,
		AssignmentGeneration: binding.Generation, SpecRevision: binding.Revision, ControllerSubjectID: "service_account:controller",
		SpecDigest: sourceDigest, ProtectedTargetsDigest: sourceDigest,
	}, AcceptedAt: time.Now().Add(-time.Minute).UTC(), EvidenceDigest: sourceDigest}
	observed := dborderbridge.NativeInitialBindingObservation{
		Accepted: accepted, Binding: p.Binding, Vault: f.session.Vault, ServerSPKISHA256: report.readback.OpenBaoServerSPKISHA256,
		Enrollment:   databaseidentity.OpenBaoEnrollment{Generation: r.Generation, NamespaceID: r.NamespaceID, MountAccessor: r.BindingAccessor},
		AssignmentID: f.session.TargetID, AssignmentGeneration: binding.Generation, AssignmentRevision: binding.Revision,
		WorkloadServiceAccountID: binding.ServiceAccountID, WorkloadClientID: binding.ClientID,
		WALGeneration: report.owner.session.Approval.Generation,
	}
	register := func(fact dborderbridge.NativeInitialBindingObservation) func() {
		t.Helper()
		release, err := sessions.registerOwner(ctx, f.session, func(context.Context, dborderowner.Key) (dborderbridge.NativePublicationObservation, error) {
			return dborderbridge.NativePublicationObservation{}, dborderowner.ErrUnavailable
		}, func(read context.Context, key dborderowner.Key) (dborderbridge.NativeInitialBindingObservation, error) {
			if key != p.Key {
				return dborderbridge.NativeInitialBindingObservation{}, dborderowner.ErrDenied
			}
			got := fact
			got.ObservedAt = time.Now().UTC()
			got.ValidUntil = got.ObservedAt.Add(dborderowner.DatabaseProviderProbeLifetime)
			return got, read.Err()
		}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return release
	}
	release := register(observed)
	defer release()
	writerID := func() string {
		t.Helper()
		writer, err := sessions.lookup(ctx, p.Key.Scope)
		if err != nil {
			t.Fatal(err)
		}
		return writer.publicationID
	}
	first := writerID()
	current, err := sessions.enrollments.reports.Read(ctx, r.Scope, r.Generation)
	if err != nil {
		t.Fatal(err)
	}
	local, err := sessions.initialBindingSource(current)
	if err != nil {
		t.Fatal(err)
	}
	checkLocal := func(want string) {
		t.Helper()
		got, err := local(ctx, p.Key)
		if want == "" {
			if err == nil || got != (kindidentity.DatabaseInitialBindingConfirmation{}) {
				t.Fatal("local issuer observed an unconfirmed writer")
			}
			return
		}
		if err != nil || got.WriterSessionID != want || got.Enrollment.Order != accepted || got.Enrollment.Binding != p.Binding {
			t.Fatalf("local issuer lost the exact writer or admission: %v", err)
		}
	}
	checkLocal(first)
	for _, edit := range []func(*DatabaseEnrollmentReportReadback){
		func(v *DatabaseEnrollmentReportReadback) { v.Assignment.AssignmentRevision++ },
		func(v *DatabaseEnrollmentReportReadback) { v.OpenBaoServerSPKISHA256[0] ^= 1 },
		func(v *DatabaseEnrollmentReportReadback) { v.Receipt.NamespaceID = "another" },
	} {
		another := current.clone()
		edit(&another)
		wrong, err := sessions.initialBindingSource(another)
		if err == nil {
			if got, err := wrong(ctx, p.Key); err == nil || got != (kindidentity.DatabaseInitialBindingConfirmation{}) {
				t.Fatal("wrong report authorized the local issuer")
			}
		}
	}
	release()
	checkLocal("")
	for _, edit := range []func(*dborderbridge.NativeInitialBindingObservation){
		func(v *dborderbridge.NativeInitialBindingObservation) { v.WALGeneration++ },
		func(v *dborderbridge.NativeInitialBindingObservation) { v.AssignmentRevision++ },
		func(v *dborderbridge.NativeInitialBindingObservation) {
			v.WorkloadServiceAccountID = "sva00000000000000009"
		},
		func(v *dborderbridge.NativeInitialBindingObservation) { v.ServerSPKISHA256[0] ^= 1 },
		func(v *dborderbridge.NativeInitialBindingObservation) { v.Enrollment.MountAccessor = "kv_other" },
	} {
		altered := observed
		edit(&altered)
		withdraw := register(altered)
		checkLocal("")
		withdraw()
	}
	release = register(observed)
	defer release()
	second := writerID()
	checkLocal(second)
	if second == first {
		t.Fatal("replacement reused a writer session")
	}
}
