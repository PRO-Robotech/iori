//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/spec"
)

func newKubernetesReportFixture(t *testing.T) *reportedAssignmentDatabaseRuntimeFixture {
	t.Helper()
	f := newReportedAssignmentDatabaseRuntimeFixture(t)
	receipt := &f.readback.Receipt
	roles, plan, err := kindidentity.DatabaseKubernetesEnrollmentManifest(receipt.Scope, receipt.Generation)
	if err != nil {
		t.Fatal(err)
	}
	receipt.Version = kindidentity.DatabaseEnrollmentKubernetesVersion
	receipt.AuthMount, receipt.AuthMountAccessor = kindidentity.FoundationAuthMount, "auth_kubernetes_test"
	receipt.IssuerSPKI, receipt.Identities = "", nil
	receipt.Kubernetes, receipt.PlanSHA256 = &roles, plan
	f.readback.IssuerSPKISHA256 = [sha256.Size]byte{}
	directory := f.owner.workload.databaseEnrollments
	directory.reports, err = newDatabaseEnrollmentReports(f.owner.cfg.InstallationID, directory.reports.observe, receipt.Version)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestKubernetesDatabaseReportRequiresExactVersionAndLiveRoles(t *testing.T) {
	f := newKubernetesReportFixture(t)
	directory := f.owner.workload.databaseEnrollments
	scope, generation := f.owner.scope, f.generation
	legacy := databaseEnrollmentReportTestRequest(databaseEnrollmentReportAt(t, scope, generation))
	if _, err := directory.reports.Report(t.Context(), legacy, time.Now()); !errors.Is(err, dborderowner.ErrDenied) || f.reads != 0 {
		t.Fatalf("certificate report reached the Kubernetes observer: %v", err)
	}
	f.reportCurrent()
	r, err := directory.reports.Read(t.Context(), scope, generation)
	if err != nil {
		t.Fatal(err)
	}
	r.Receipt.Kubernetes.ReaderRole = "changed-by-reader"
	if _, err := directory.reports.Read(t.Context(), scope, generation); err != nil {
		t.Fatal("reader mutated the verified report", err)
	}
	f.readback.IssuerSPKISHA256[0] = 1
	if _, err := directory.reports.Read(t.Context(), scope, generation); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("mixed certificate and Kubernetes enrollment", err)
	}
	f.readback.IssuerSPKISHA256 = [sha256.Size]byte{}
	f.reportCurrent()
	f.readback.Receipt.Kubernetes.WriterRole = "foreign-writer"
	if _, err := directory.reports.Read(t.Context(), scope, generation); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("drift in the installed role accepted", err)
	}
}

func TestKubernetesDatabaseRuntimeRequiresIndependentOrderAuthority(t *testing.T) {
	f := newKubernetesReportFixture(t)
	f.reportCurrent()
	if _, err := f.open(); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("legacy probe accepted without a provisioner", err)
	}
	probe := &f.supplied.ProviderProbe.OpenBao
	probe.DatabaseEnrollment = nil
	if _, err := f.open(); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("mount-only enrollment was accepted", err)
	}
	calls := 0
	probe.ConfirmEnrollment = func(ctx context.Context, q dbordereffect.OpenBaoProviderEnrollmentQuery) (dbordereffect.OpenBaoProviderEnrollmentObservation, error) {
		calls++
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("unbounded order authority")
		}
		now := time.Now()
		return dbordereffect.OpenBaoProviderEnrollmentObservation{Query: q, MeasuredAt: now, ValidUntil: now.Add(20 * time.Second)}, nil
	}
	if run, err := f.open(); err != nil || run == nil {
		t.Fatal("failed to prepare Kubernetes writer", err)
	}
	directory := f.owner.workload.databaseEnrollments
	confirmed := f.owner.session.ConfirmedScopeEnrollment
	r, err := directory.readForWriter(t.Context(), confirmed)
	if err != nil {
		t.Fatal(err)
	}
	runtime := f.supplied
	if err := r.bind(&runtime); err != nil {
		t.Fatal(err)
	}
	runtime, err = f.owner.workload.bindAssignmentDatabaseAuthorities(t.Context(), f.registry, confirmed.Binding, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.bindProbe(directory, confirmed, &runtime); err != nil {
		t.Fatal(err)
	}
	if runtime.ProviderProbe == f.supplied.ProviderProbe {
		t.Fatal("factory's probe was overwritten")
	}
	broker := runtime.Owner.OpenBao.Broker
	query := dbordereffect.OpenBaoProviderEnrollmentQuery{Scope: f.owner.scope, Class: spec.DatabaseClassPostgresSmall, Audit: broker.AuditClock.Source,
		VaultPathPrefix: broker.VaultPathPrefix, Generation: f.generation, ServerSPKI: broker.ServerSPKISHA256}
	confirm := runtime.ProviderProbe.OpenBao.ConfirmEnrollment
	for _, change := range []func(*dbordereffect.OpenBaoProviderEnrollmentQuery){
		func(q *dbordereffect.OpenBaoProviderEnrollmentQuery) { q.Scope.Address.AccountID = "foreign" },
		func(q *dbordereffect.OpenBaoProviderEnrollmentQuery) { q.Audit.NamespaceID = "foreign" },
		func(q *dbordereffect.OpenBaoProviderEnrollmentQuery) { q.Class = "foreign" },
		func(q *dbordereffect.OpenBaoProviderEnrollmentQuery) { q.VaultPathPrefix += "/foreign" },
		func(q *dbordereffect.OpenBaoProviderEnrollmentQuery) { q.ServerSPKI[0] ^= 1 },
		func(q *dbordereffect.OpenBaoProviderEnrollmentQuery) { q.Generation = "foreign" },
	} {
		bad := query
		change(&bad)
		if _, err := confirm(t.Context(), bad); !errors.Is(err, dborderowner.ErrDenied) || calls != 0 {
			t.Fatal("unexpected query reached order authority", err)
		}
	}
	reads := f.reads
	evidence, err := confirm(t.Context(), query)
	if err != nil || calls != 1 || f.reads != reads+1 || evidence.Query != query ||
		evidence.ValidUntil.After(time.Now().Add(dborderowner.DatabaseProviderProbeLifetime)) {
		t.Fatalf("missing live proof or TTL clamp: %v", err)
	}
	f.readback.Receipt.BindingAccessor = "kv_recreated"
	if _, err := confirm(t.Context(), query); !errors.Is(err, dborderowner.ErrDenied) || calls != 1 {
		t.Fatal("changed mount reached the order authority", err)
	}
}
