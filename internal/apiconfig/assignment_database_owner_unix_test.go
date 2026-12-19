//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadplanapproval"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestConfirmedAssignmentStartsBoundNativeOwner(t *testing.T) {
	f := newAssignmentDatabaseOwnerFixture(t)
	f.cfg.PollInterval, f.cfg.Timeout = Duration(time.Second), Duration(time.Second)
	f.session.Binding.Generation, f.session.Binding.Revision = 1, 2
	confirmed := dborderbridge.ConfirmedScopeEnrollment{Binding: f.session.Binding, Enrollment: f.session.Enrollment}
	reader, runtime := f.targets, f.session.Runtime
	runtime.Owner.Targets = nil
	registry := &dborderbridge.InstallationRegistry{InstallationID: f.cfg.InstallationID, Targets: reader}
	attempt, cancel := context.WithCancel(t.Context())
	defer cancel()
	address := fenceproof.Address(f.scope.Address)
	open := f.workload.openDatabaseOrderScope(f.cfg, registry, func(ctx context.Context, got fenceproof.Address) (dborderbridge.ConfirmedScopeEnrollment, error) {
		if ctx != attempt || got != address {
			t.Fatal("scope did not reach the bounded enrollment callback")
		}
		return confirmed, nil
	})
	buildCalls := 0
	f.workload.databaseOrderRuntime = func(ctx context.Context, got dborderbridge.ConfirmedScopeEnrollment) (NativeDatabaseOrderRuntime, time.Time, error) {
		if ctx != attempt || got != confirmed {
			t.Fatal("runtime builder lost the confirmed enrollment")
		}
		buildCalls++
		return runtime, f.session.ValidUntil.Add(time.Hour), nil
	}
	if stale, err := open(attempt, address, 1, 1); !errors.Is(err, dborderowner.ErrDenied) || stale.Run != nil || buildCalls != 0 {
		t.Fatalf("stale listing reached runtime factory: %v", err)
	}
	owner, err := open(attempt, address, 1, 2)
	if err != nil || buildCalls != 1 || !owner.ValidUntil.Equal(f.session.Binding.ExpiresAt) {
		t.Fatalf("confirmed enrollment did not open a bounded owner: %v", err)
	}
	cancel()
	if err := owner.Run(t.Context()); !errors.Is(err, dborderowner.ErrDenied) || f.targets.calls != 1 {
		t.Fatalf("real owner did not recheck revoked access independently of the canceled registration context: %v", err)
	}
}

func TestAssignmentDatabaseOwnerUsesInstalledWriterSession(t *testing.T) {
	f := newAssignmentDatabaseOwnerFixture(t)
	config, err := f.workload.databaseOrderOwnerRuntime(f.cfg, f.scope, f.session)
	if err != nil {
		t.Fatal(err)
	}
	db := config.Owner.Database.ConnConfig
	if db.User != f.session.Enrollment.Writer.Name || db.Password != "" || db.Database != "iori" ||
		db.TLSConfig == nil || db.TLSConfig.ServerName != db.Host || db.TLSConfig.InsecureSkipVerify ||
		config.Owner.Database.AfterConnect == nil || config.Owner.WAL != f.workload.embedded.wal {
		t.Fatal("scoped owner did not acquire the installed TLS, scope login and WAL authority")
	}
	if f.session.Runtime.Owner.Database != nil || f.session.Runtime.Owner.WAL != nil || f.session.Runtime.Owner.CNPG.Writer.Credentials != nil {
		t.Fatal("binding changed the original native owner configuration")
	}
	port := config.Owner.CNPG.Writer
	if token, err := port.Credentials(t.Context(), port.Namespace, port.Writer); err != nil || token != "installation-test-token" {
		t.Fatalf("scoped owner did not use the installation Pod credential: %v", err)
	}
	foreign := port.Namespace
	foreign.Scope.Address.EnvironmentID = "ien-00000000000000002"
	if token, err := port.Credentials(t.Context(), foreign, port.Writer); !errors.Is(err, dborderowner.ErrDenied) || token != "" {
		t.Fatalf("Pod credential returned for another Environment: %v", err)
	}

	if err := f.workload.runDatabaseOrderOwner(t.Context(), f.cfg, f.scope, f.session); !errors.Is(err, dborderowner.ErrDenied) || f.targets.calls != 1 {
		t.Fatalf("withdrawn live target continued to the owner: %v, reads=%d", err, f.targets.calls)
	}
	admission := databaseOrderRuntimeAdmission(t, f.session.Runtime, f.workload.databaseAdmission)
	release, err := f.workload.databaseAdmission.Activate(admission)
	if err != nil {
		t.Fatalf("startup failure left the admission occupied: %v", err)
	}
	release()
}

func TestAssignmentDatabaseOwnerRejectsForeignSessions(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*assignmentDatabaseOwnerFixture)
		want error
	}{
		{"another installation", func(f *assignmentDatabaseOwnerFixture) { f.cfg.InstallationID = "other" }, dborderowner.ErrDenied},
		{"another account", func(f *assignmentDatabaseOwnerFixture) { f.session.Enrollment.Scope.Address.AccountID = "other" }, dborderowner.ErrDenied},
		{"another project", func(f *assignmentDatabaseOwnerFixture) { f.session.Enrollment.Scope.Address.ProjectID = "other" }, dborderowner.ErrDenied},
		{"another application", func(f *assignmentDatabaseOwnerFixture) {
			f.session.Enrollment.Scope.Address.ApplicationID = "iap-00000000000000002"
		}, dborderowner.ErrDenied},
		{"another Environment", func(f *assignmentDatabaseOwnerFixture) {
			f.session.Enrollment.Scope.Address.EnvironmentID = "ien-00000000000000002"
		}, dborderowner.ErrDenied},
		{"foreign registry scope", func(f *assignmentDatabaseOwnerFixture) {
			f.session.Runtime.Owner.Registry.Scope.Address.EnvironmentID = "ien-00000000000000002"
		}, dborderowner.ErrDenied},
		{"foreign registration binding", func(f *assignmentDatabaseOwnerFixture) {
			f.session.Binding.Scope.Address.EnvironmentID = "ien-00000000000000002"
		}, dborderowner.ErrDenied},
		{"foreign writer namespace lifetime", func(f *assignmentDatabaseOwnerFixture) {
			f.session.Runtime.Owner.CNPG.Writer.Namespace.NamespaceUID = "00000000-0000-4000-8000-000000000004"
		}, dborderowner.ErrDenied},
		{"another login generation", func(f *assignmentDatabaseOwnerFixture) { f.session.Enrollment.Generation++ }, dborderowner.ErrDenied},
		{"metadata login used as writer", func(f *assignmentDatabaseOwnerFixture) {
			f.session.Enrollment.Writer = f.session.Enrollment.Reader
		}, dborderowner.ErrDenied},
		{"missing writer OID", func(f *assignmentDatabaseOwnerFixture) { f.session.Enrollment.Writer.OID = 0 }, dborderowner.ErrDenied},
		{"provisioner login supplied by the session", func(f *assignmentDatabaseOwnerFixture) {
			var err error
			f.session.Runtime.Owner.Database, err = f.workload.embedded.effect.Database.Load()
			if err != nil {
				f.t.Fatal(err)
			}
		}, dborderowner.ErrInvalid},
		{"external admission listener", func(f *assignmentDatabaseOwnerFixture) {
			f.session.Runtime.Admission.Address = "127.0.0.1:9444"
		}, dborderowner.ErrInvalid},
		{"provider listener", func(f *assignmentDatabaseOwnerFixture) {
			f.session.Runtime.Provider = &NativeDatabaseProviderRuntime{}
		}, dborderowner.ErrInvalid},
		{"lease outlives enrollment", func(f *assignmentDatabaseOwnerFixture) {
			f.session.ValidUntil = f.session.Binding.ExpiresAt.Add(time.Second)
		}, dborderowner.ErrUnavailable},
		{"expired session", func(f *assignmentDatabaseOwnerFixture) { f.session.ValidUntil = time.Now().Add(-time.Minute) }, dborderowner.ErrUnavailable},
		{"missing mounted admission", func(f *assignmentDatabaseOwnerFixture) { f.workload.databaseAdmission = nil }, dborderowner.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAssignmentDatabaseOwnerFixture(t)
			tc.edit(f)
			if err := f.workload.runDatabaseOrderOwner(t.Context(), f.cfg, f.scope, f.session); !errors.Is(err, tc.want) || f.targets.calls != 0 {
				t.Fatalf("scope failure continued to the target or owner: %v, reads=%d", err, f.targets.calls)
			}
		})
	}
}

type assignmentDatabaseOwnerFixture struct {
	t        *testing.T
	workload *loadedAssignmentInstallationWorkload
	cfg      assignmentControllerConfig
	scope    dborderowner.Scope
	session  assignmentDatabaseOwnerSession
	targets  *assignmentDatabaseOwnerTargets
}

func newAssignmentDatabaseOwnerFixture(t *testing.T) *assignmentDatabaseOwnerFixture {
	t.Helper()
	issuer := newDatabaseReferenceTestAuthority(t)
	leaf := issuer.credential(t, "iori_controller", 10, "")
	dsn := fmt.Sprintf("postgresql://iori_workload_fence@iori-postgres-rw.prt-iori.svc:5432/iori?sslmode=verify-full&sslcert=%s&sslkey=%s", leaf.CertificateFile, leaf.KeyFile)
	database := Database{CAFile: issuer.ca, DSNFile: writeFile(t, issuer.dir, "controller.dsn", []byte(dsn), 0600)}
	runtime := databaseOrderRuntimeFixture()
	namespace := runtime.Owner.CNPG.Writer.Namespace
	scope := namespace.Scope
	writer, reader, err := dborderowner.ScopeProviderLoginNames(scope, 1)
	if err != nil {
		t.Fatal(err)
	}
	const controller, home, audience = "controller", "installation-home", "urn:iori:vault:workload"
	workload := &loadedAssignmentInstallationWorkload{
		config: assignmentControllerInstallationWorkload{ClusterID: namespace.ClusterID, NativeAdmission: &assignmentNativeCreateAdmission{},
			DatabaseOrderRegistry: &assignmentDatabaseOrderRegistry{InfraNamespaceUID: namespace.NamespaceUID, RequiredPlatforms: []string{"linux/amd64"}}},
		owner:             assignmentControllerOwner{Kind: "workloads", TargetID: "workload", WorkloadComponentID: "worker"},
		databaseAdmission: databaseOrderMountedAdmission(t, runtime),
		tokenScope:        installationKubernetesTokenScope{namespace: "prt-iori", serviceAccount: "iori-controller"},
		effectCredential:  func(context.Context) (string, error) { return "installation-test-token", nil },
		embedded: &loadedAssignmentEmbeddedWorkload{wal: &walauthority.Client{}, effect: workloadEffectConfiguration{Database: database},
			local: &loadedAssignmentLocalPlan{preparation: &loadedWorkloadPlanPreparation{material: workloadplanapproval.MaterialConfig{VaultAudience: audience}}}},
	}
	workload.embedded.pin.Target.TargetID = workload.owner.TargetID
	targets := &assignmentDatabaseOwnerTargets{t: t, controller: controller, home: home, scope: scope}
	runtime.Owner.Targets = targets
	runtime.Owner.ControllerID, runtime.Owner.ControllerHomeAccountID = controller, home
	runtime.Owner.InstallationWorkload = dborderbridge.InstallationWorkloadTarget{
		TargetID: workload.owner.TargetID, ComponentID: workload.owner.WorkloadComponentID, RequiredPlatforms: []string{"linux/amd64"},
	}
	runtime.Owner.Registry = dborderowner.Config{Scope: scope, ClusterID: namespace.ClusterID, NamespaceUID: namespace.NamespaceUID, EnvironmentScoped: true}
	expires := time.Now().Add(time.Minute)
	return &assignmentDatabaseOwnerFixture{t: t, workload: workload, scope: scope, targets: targets,
		cfg: assignmentControllerConfig{InstallationID: scope.InstallationID, Iori: assignmentControllerIori{ControllerID: controller, AccountID: home}},
		session: assignmentDatabaseOwnerSession{Runtime: runtime, ValidUntil: expires,
			Binding: dborderbridge.InstallationScopeBinding{Scope: scope, ExpiresAt: expires},
			Enrollment: dborderowner.ScopeEnrollment{Scope: scope, Generation: 1,
				Writer: dborderowner.ScopeLogin{Name: writer, OID: 10}, Reader: dborderowner.ScopeLogin{Name: reader, OID: 20}}},
	}
}

type assignmentDatabaseOwnerTargets struct {
	t                *testing.T
	controller, home string
	scope            dborderowner.Scope
	calls            int
}

func (r *assignmentDatabaseOwnerTargets) BoundController() (string, string) {
	return r.controller, r.home
}

func (r *assignmentDatabaseOwnerTargets) GetTarget(_ context.Context, environment string) (*ioriv1.ControllerTarget, error) {
	r.t.Helper()
	r.calls++
	if environment != r.scope.Address.EnvironmentID {
		r.t.Fatalf("read target for another Environment: %s", environment)
	}
	return nil, status.Error(codes.PermissionDenied, "target withdrawn")
}
