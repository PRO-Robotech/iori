//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

func TestAssignmentDatabaseRuntimeWaitsForReportedEnrollment(t *testing.T) {
	f := newReportedAssignmentDatabaseRuntimeFixture(t)
	if session, err := f.open(); !errors.Is(err, dborderowner.ErrUnavailable) || session != nil || f.builds != 0 {
		t.Fatalf("unreported scope reached the runtime factory: calls=%d err=%v", f.builds, err)
	}
	f.reportCurrent()
	peer := f.owner.cfg.DatabaseOrderDirectory.PublicationPeer
	peer.UseActiveAssignment = false
	peer.Address = fenceproof.Address{AccountID: "other-tenant"}
	if session, err := f.open(); !errors.Is(err, dborderowner.ErrDenied) || session != nil || f.builds != 0 {
		t.Fatalf("scope outside the publication peer's profile reached the factory: calls=%d err=%v", f.builds, err)
	}
	peer.UseActiveAssignment = true
	peer.Address = fenceproof.Address{}
	material := &f.owner.workload.embedded.local.preparation.material
	material.DatabaseMounts = []string{"other-mount"}
	if session, err := f.open(); !errors.Is(err, dborderowner.ErrDenied) || session != nil || f.builds != 0 {
		t.Fatalf("different installation mount reached the factory: calls=%d err=%v", f.builds, err)
	}
	material.DatabaseMounts = []string{f.readback.Receipt.BindingMount}
	run, err := f.open()
	if err != nil || run == nil || f.builds != 1 {
		t.Fatalf("the reported enrollment did not prepare a writer lease: calls=%d err=%v", f.builds, err)
	}
	reads := f.reads
	if err := run(t.Context()); !errors.Is(err, dborderowner.ErrDenied) || f.reads != reads+1 || f.owner.targets.calls != 1 {
		t.Fatalf("Run must freshly confirm the report, then reach the existing target guard: reads=%d targets=%d err=%v", f.reads, f.owner.targets.calls, err)
	}
	if _, err := f.owner.workload.databaseWriterSessions.resolve(t.Context(), f.owner.scope); !errors.Is(err, dborderowner.ErrNotFound) {
		t.Fatalf("the denied target acquired a writer session: %v", err)
	}
}

func TestAssignmentDatabaseRuntimeRechecksReportBeforeOpeningOwner(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*reportedAssignmentDatabaseRuntimeFixture)
		want   error
	}{
		{"SQL or WAL unavailable", func(f *reportedAssignmentDatabaseRuntimeFixture) { f.sqlErr = dborderowner.ErrUnavailable }, dborderowner.ErrUnavailable},
		{"OpenBao generation changed", func(f *reportedAssignmentDatabaseRuntimeFixture) {
			f.generation = "8d78bbfb-2615-4845-a8cf-6adf471efa03"
		}, dborderowner.ErrUnavailable},
		{"OpenBao mount recreated", func(f *reportedAssignmentDatabaseRuntimeFixture) { f.readback.Receipt.BindingAccessor = "kv_replaced" }, dborderowner.ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newReportedAssignmentDatabaseRuntimeFixture(t)
			f.reportCurrent()
			run, err := f.open()
			if err != nil || run == nil {
				t.Fatalf("verified report did not prepare a session: %v", err)
			}
			tc.change(f)
			if err := run(t.Context()); !errors.Is(err, tc.want) || f.owner.targets.calls != 0 {
				t.Fatalf("Run reached native owner after evidence changed: calls=%d err=%v", f.owner.targets.calls, err)
			}
		})
	}
}

func TestAssignmentDatabaseRuntimePinsReportToWriter(t *testing.T) {
	f := newReportedAssignmentDatabaseRuntimeFixture(t)
	f.reportCurrent()
	directory := f.owner.workload.databaseEnrollments
	read, err := directory.readForWriter(t.Context(), f.owner.session.ConfirmedScopeEnrollment)
	if err != nil {
		t.Fatal(err)
	}
	base := f.supplied.ProviderProbe.OpenBao.DatabaseEnrollment
	runtime := f.supplied
	if err := read.bind(&runtime); err != nil {
		t.Fatal(err)
	}
	bao, receipt := runtime.Owner.OpenBao, read.readback.Receipt
	probe := runtime.ProviderProbe.OpenBao.DatabaseEnrollment
	spki, err := ownerFingerprint(receipt.Identities[0].SPKISHA256)
	if err != nil {
		t.Fatal(err)
	}
	if bao.Broker.AuditClock.Source.NamespaceID != receipt.NamespaceID || bao.Broker.AuditClock.Source.MountAccessor != receipt.BindingAccessor ||
		bao.Broker.ServerSPKISHA256 != read.readback.OpenBaoServerSPKISHA256 || bao.Enrollment.Generation != receipt.Generation ||
		probe.AuthMountAccessor != receipt.AuthMountAccessor || probe.EntityID != receipt.Identities[0].EntityID || probe.CertificateSPKISHA256 != spki ||
		runtime.ProviderProbe == f.supplied.ProviderProbe || base.AuthMountAccessor != "" || base.EntityID != "" || base.CertificateSPKISHA256 != ([sha256.Size]byte{}) {
		t.Fatal("the runtime did not get independent copies of the verified OpenBao pins")
	}
	runtime = f.supplied
	runtime.Owner.OpenBao.Broker.AuditClock.Source.NamespaceID = "overridden"
	if err := read.bind(&runtime); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("the factory overrode the OpenBao namespace ID: %v", err)
	}
	base.EntityID = "wrong-entity"
	runtime = f.supplied
	if err := read.bind(&runtime); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("the factory overrode the live provisioner identity: %v", err)
	}
	// A report for the right scope and OpenBao generation can belong to a
	// different revision, workload identity or WAL approval.
	for name, change := range map[string]func(*dborderbridge.ConfirmedScopeEnrollment){
		"assignment": func(e *dborderbridge.ConfirmedScopeEnrollment) { e.Binding.Generation++ },
		"revision":   func(e *dborderbridge.ConfirmedScopeEnrollment) { e.Binding.Revision++ },
		"workload":   func(e *dborderbridge.ConfirmedScopeEnrollment) { e.Binding.ClientID = "soc00000000000000002" },
		"WAL":        func(e *dborderbridge.ConfirmedScopeEnrollment) { e.Approval.Generation++ },
	} {
		t.Run(name, func(t *testing.T) {
			other := f.owner.session.ConfirmedScopeEnrollment
			change(&other)
			if _, err := directory.readForWriter(t.Context(), other); !errors.Is(err, dborderowner.ErrDenied) {
				t.Fatalf("the report transferred to a different writer binding: %v", err)
			}
		})
	}
}

func TestAssignmentDatabaseRuntimeRejectsNewReceiptForExistingLease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newReportedAssignmentDatabaseRuntimeFixture(t)
		f.owner.session.Binding.ExpiresAt = time.Now().Add(2 * databaseEnrollmentReportRetention)
		f.reportCurrent()
		directory := f.owner.workload.databaseEnrollments
		confirmed := f.owner.session.ConfirmedScopeEnrollment
		read, err := directory.readForWriter(t.Context(), confirmed)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(databaseEnrollmentReportRetention)
		f.readback.Receipt.BindingAccessor = "kv_recreated"
		f.reportCurrent()
		if _, err := directory.readForWriter(t.Context(), confirmed); err != nil {
			t.Fatalf("freshly reported incarnation could not be read: %v", err)
		}
		if err := read.confirm(t.Context(), directory, confirmed); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("the old runtime inherited a different receipt: %v", err)
		}
	})
}

type reportedAssignmentDatabaseRuntimeFixture struct {
	t          *testing.T
	owner      *assignmentDatabaseOwnerFixture
	registry   dborderbridge.InstallationRegistry
	supplied   NativeDatabaseOrderRuntime
	readback   DatabaseEnrollmentReportReadback
	generation string
	sqlErr     error
	builds     int
	reads      int
}

func newReportedAssignmentDatabaseRuntimeFixture(t *testing.T) *reportedAssignmentDatabaseRuntimeFixture {
	t.Helper()
	owner, registry, supplied := assignmentDatabaseAuthoritiesFixture(t)
	const generation = "8d78bbfb-2615-4845-a8cf-6adf471efa01"
	f := &reportedAssignmentDatabaseRuntimeFixture{t: t, owner: owner, registry: registry, supplied: supplied, generation: generation,
		readback: databaseEnrollmentReportAt(t, owner.scope, generation)}
	material := &owner.workload.embedded.local.preparation.material
	material.DatabaseMounts = []string{f.readback.Receipt.BindingMount}
	material.Vault.KVMount = f.readback.Receipt.PrimaryMount
	key := sha256.Sum256([]byte("Kubernetes API fixture key"))
	owner.cfg.DatabaseOrderDirectory = &assignmentDatabaseOrderDirectory{
		PublicationPeer: &AssignmentDatabasePublicationPeer{UseActiveAssignment: true},
		Listen:          ControllerListener{Address: ":9444", CertificateFile: "/tls/directory.crt", KeyFile: "/tls/directory.key", ClientCAFile: "/tls/client-ca.crt"},
		PeerURI:         "spiffe://owner.example/metadata", PeerSPKISHA256: hex.EncodeToString(key[:]),
		GuardConfigFile: "/etc/iori/cnpg-guard.json", KubernetesSPKISHA256: hex.EncodeToString(key[:]), CNPGWebhookName: "create.iori.example",
	}
	f.supplied.Owner.Registry.VaultPathPrefix = f.readback.Receipt.BindingMount + "/data/orders"
	f.supplied.Owner.CNPG.Writer.ServerSPKISHA256 = key
	f.supplied.Owner.CNPG.Observer.WebhookName = owner.cfg.DatabaseOrderDirectory.CNPGWebhookName
	broker := &f.supplied.Owner.OpenBao.Broker
	broker.AuditClock.Source.NamespaceID, broker.AuditClock.Source.MountAccessor = "", ""
	broker.ServerSPKISHA256, f.supplied.Owner.OpenBao.Enrollment.Generation = [sha256.Size]byte{}, ""
	f.supplied.ProviderProbe = &dborderbridge.NativeDatabaseProviderProbeConfig{
		OpenBao: dbordereffect.OpenBaoProviderProbeAuthorities{DatabaseEnrollment: &dbordereffect.OpenBaoDatabaseEnrollmentConfig{}},
	}
	var err error
	owner.workload.databaseWriterSessions, err = newActiveDatabaseWriterSessions(owner.cfg.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	directory := &databaseEnrollmentDirectory{
		targetID: registry.Workload.TargetID,
		loadKeys: func(_ context.Context, enrolled dborderbridge.ConfirmedScopeEnrollment) ([]dborderowner.Key, error) {
			return []dborderowner.Key{{Scope: enrolled.Binding.Scope, RequestID: "primary"}}, nil
		},
		confirm: func(ctx context.Context, enrolled dborderbridge.ConfirmedScopeEnrollment) (string, error) {
			if _, bounded := ctx.Deadline(); !bounded || enrolled.Enrollment != owner.session.Enrollment {
				t.Fatal("registry did not receive the exact pair and a live deadline")
			}
			return f.generation, f.sqlErr
		},
	}
	directory.reports, err = NewDatabaseEnrollmentReports(owner.cfg.InstallationID, func(ctx context.Context, scope dborderowner.Scope, generation string) (DatabaseEnrollmentReportReadback, error) {
		f.reads++
		readback := f.readback
		var err error
		readback.Assignment, err = directory.confirmCurrent(ctx, scope, generation)
		return readback, err
	})
	if err != nil {
		t.Fatal(err)
	}
	owner.workload.databaseEnrollments = directory
	owner.workload.databaseOrderRuntime = func(_ context.Context, input AssignmentDatabaseOrderRuntimeEnrollment) (NativeDatabaseOrderRuntime, time.Time, error) {
		f.builds++
		if input.ConfirmedScopeEnrollment != owner.session.ConfirmedScopeEnrollment || input.OpenBao == nil ||
			!reflect.DeepEqual(input.OpenBao.Receipt, f.readback.Receipt) || input.OpenBao.OpenBaoServerSPKISHA256 != f.readback.OpenBaoServerSPKISHA256 {
			t.Fatal("factory did not receive the exact independently confirmed report and SQL enrollment")
		}
		if input.OpenBao.Receipt.Kubernetes != nil {
			input.OpenBao.Receipt.Kubernetes.ObserverRole = "factory-local"
		} else {
			input.OpenBao.Receipt.Identities[0].EntityID = "factory-local"
		}
		return f.supplied, owner.session.ValidUntil, nil
	}
	return f
}

func (f *reportedAssignmentDatabaseRuntimeFixture) reportCurrent() {
	f.t.Helper()
	directory := f.owner.workload.databaseEnrollments
	if err := directory.remember(f.t.Context(), f.owner.session.ConfirmedScopeEnrollment); err != nil {
		f.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.t.Context(), dborderowner.DatabaseProviderProbeLifetime)
	defer cancel()
	request := databaseEnrollmentReportTestRequest(f.readback)
	started := time.Now()
	fact, err := directory.confirmCurrent(ctx, f.owner.scope, f.generation)
	if err != nil {
		f.t.Fatal(err)
	}
	if request.Version == kindidentity.DatabaseEnrollmentKubernetesVersion {
		current := f.readback
		current.Assignment = fact
		request = databaseEnrollmentV2ReportTestRequest(f.t, current, request.Nonce, true)
	}
	request.Assignment = fact
	if _, err := directory.reports.Report(ctx, request, started); err != nil {
		f.t.Fatal(err)
	}
}

func (f *reportedAssignmentDatabaseRuntimeFixture) open() (func(context.Context) error, error) {
	confirmed := f.owner.session.ConfirmedScopeEnrollment
	open := f.owner.workload.openDatabaseOrderScope(f.owner.cfg, &f.registry, func(ctx context.Context, _ fenceproof.Address) (dborderbridge.ConfirmedScopeEnrollment, error) {
		return confirmed, f.owner.workload.databaseEnrollments.remember(ctx, confirmed)
	})
	session, err := open(f.t.Context(), fenceproof.Address(f.owner.scope.Address), confirmed.Binding.Generation, confirmed.Binding.Revision)
	return session.Run, err
}
