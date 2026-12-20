//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadplanapproval"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestConfirmedAssignmentStartsBoundNativeOwner(t *testing.T) {
	f := newAssignmentDatabaseOwnerFixture(t)
	f.cfg.PollInterval, f.cfg.Timeout = Duration(time.Second), Duration(time.Second)
	confirmed := f.session.ConfirmedScopeEnrollment
	reader, runtime := f.targets, f.session.Runtime
	runtime.Owner.Targets = nil
	registry := &dborderbridge.InstallationRegistry{
		InstallationID: f.cfg.InstallationID, ControllerID: f.cfg.Iori.ControllerID, HomeAccountID: f.cfg.Iori.AccountID,
		Workload: runtime.Owner.InstallationWorkload, ClusterID: f.session.Binding.ClusterID, VaultAudience: f.session.Binding.VaultAudience,
		Targets: reader,
	}
	attempt, cancel := context.WithCancel(t.Context())
	var leaseLimit time.Time
	expectedLimit := confirmed.Binding.ExpiresAt
	defer cancel()
	address := fenceproof.Address(f.scope.Address)
	open := f.workload.openDatabaseOrderScope(f.cfg, registry, func(ctx context.Context, got fenceproof.Address) (dborderbridge.ConfirmedScopeEnrollment, error) {
		if ctx != attempt || got != address {
			t.Fatal("scope did not reach the bounded enrollment callback")
		}
		return confirmed, nil
	})
	buildCalls := 0
	f.workload.databaseOrderRuntime = func(ctx context.Context, got AssignmentDatabaseOrderRuntimeEnrollment) (NativeDatabaseOrderRuntime, time.Time, error) {
		until, bounded := ctx.Deadline()
		leaseLimit = until
		if !bounded || until.After(expectedLimit) || got.ConfirmedScopeEnrollment != confirmed || got.OpenBao != nil {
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
	confirmed.Binding.ExpiresAt = time.Now().Add(time.Hour)
	started := time.Now()
	expectedLimit = started.Add(assignmentDatabaseOwnerLease + time.Second)
	capped, err := open(attempt, address, 1, 2)
	if err != nil || buildCalls != 2 || !capped.ValidUntil.Equal(leaseLimit) ||
		capped.ValidUntil.Before(started.Add(assignmentDatabaseOwnerLease)) {
		t.Fatalf("factory lease exceeded the installation owner slot or used the preparation context as its lifetime: %v", err)
	}
	cancel()
	if err := owner.Run(t.Context()); !errors.Is(err, dborderowner.ErrDenied) || f.targets.calls != 1 {
		t.Fatalf("real owner did not recheck revoked access independently of the canceled registration context: %v", err)
	}
}

func TestAssignmentDatabaseOwnerUsesInstalledWriterSession(t *testing.T) {
	f := newAssignmentDatabaseOwnerFixture(t)
	config, err := f.workload.databaseOrderOwnerRuntime(t.Context(), f.cfg, f.scope, f.session)
	if err != nil {
		t.Fatal(err)
	}
	db := config.Owner.Database.ConnConfig
	if db.User != f.session.Enrollment.Writer.Name || db.Password != "" || db.Database != "iori" ||
		db.TLSConfig == nil || db.TLSConfig.ServerName != db.Host || db.TLSConfig.InsecureSkipVerify ||
		config.Owner.Database.AfterConnect == nil || config.Owner.WAL != (assignmentDatabaseSessionWAL{live: f.workload.embedded.wal, enrolled: f.session.Approval}) {
		t.Fatal("scoped owner did not acquire the installed TLS, scope login and WAL authority")
	}
	if f.session.Runtime.Owner.Database != nil || f.session.Runtime.Owner.WAL != nil || f.session.Runtime.Owner.CNPG.Writer.Credentials != nil {
		t.Fatal("binding changed the original native owner configuration")
	}
	port := config.Owner.CNPG.Writer
	if token, err := port.Credentials(t.Context(), port.Namespace, port.Writer); err != nil || token != f.token {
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
		{"unconfirmed WAL", func(f *assignmentDatabaseOwnerFixture) { f.session.Approval = store.WALApproval{} }, dborderowner.ErrDenied},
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
		{"foreign Kubernetes origin", func(f *assignmentDatabaseOwnerFixture) {
			f.session.Runtime.Owner.CNPG.Writer.Origin = "https://foreign.example"
		}, dborderowner.ErrDenied},
		{"another Kubernetes writer UID", func(f *assignmentDatabaseOwnerFixture) {
			f.session.Runtime.Owner.CNPG.Writer.Writer.UID = "00000000-0000-4000-8000-000000000005"
		}, dborderowner.ErrDenied},
		{"another OpenBao namespace", func(f *assignmentDatabaseOwnerFixture) { f.session.Runtime.Owner.Registry.Vault.Namespace = "foreign" }, dborderowner.ErrDenied},
		{"another OpenBao mount", func(f *assignmentDatabaseOwnerFixture) { f.session.Runtime.Owner.Registry.Vault.KVMount = "foreign" }, dborderowner.ErrDenied},
		{"another protected target digest", func(f *assignmentDatabaseOwnerFixture) {
			f.session.Binding.TargetsDigest = f.session.Binding.SpecDigest
		}, dborderowner.ErrDenied},
		{"another controller in the live binding", func(f *assignmentDatabaseOwnerFixture) { f.session.Binding.ControllerID = "foreign" }, dborderowner.ErrDenied},
		{"missing binding store authority", func(f *assignmentDatabaseOwnerFixture) { f.workload.embedded.local.preparation.database = nil }, dborderowner.ErrUnavailable},
		{"missing independent order admission authority", func(f *assignmentDatabaseOwnerFixture) { f.session.Runtime.Owner.Admission = nil }, dborderowner.ErrInvalid},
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
	token    string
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
	const podName = "iori-controller-fixture"
	kube := effectKubernetes{Origin: "https://kubernetes.fixture.test", CAFile: issuer.ca}
	roots, err := LoadRoots(kube.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	token := installationAPITokenFixture(t, func(claims map[string]any) {
		claims["jti"] = "00000000-0000-4000-8000-000000000004"
		claims["kubernetes.io"].(map[string]any)["serviceaccount"].(map[string]string)["uid"] = runtime.Owner.CNPG.Writer.Writer.UID
	})
	preparation := &loadedWorkloadPlanPreparation{clusterID: namespace.ClusterID, database: &referencemeta.DatabaseWorkloadClient{},
		material: workloadplanapproval.MaterialConfig{VaultAudience: audience, DatabaseMounts: []string{"database"},
			Vault: vaultkv.Endpoint{Origin: "https://bao.fixture.test", KVMount: "primary", AuthMode: vaultkv.AuthProtectedOAuth}}}
	workload := &loadedAssignmentInstallationWorkload{
		config: assignmentControllerInstallationWorkload{ClusterID: namespace.ClusterID, NativeAdmission: &assignmentNativeCreateAdmission{},
			DatabaseOrderRegistry: &assignmentDatabaseOrderRegistry{InfraNamespaceUID: namespace.NamespaceUID, RequiredPlatforms: []string{"linux/amd64"}}},
		owner:             assignmentControllerOwner{Kind: "workloads", TargetID: "workload", WorkloadComponentID: "worker"},
		databaseAdmission: databaseOrderMountedAdmission(t, runtime),
		tokenScope:        installationKubernetesTokenScope{namespace: "prt-iori", serviceAccount: "iori-controller", podName: podName, podUID: installationFixturePodUID},
		effectCredential:  func(context.Context) (string, error) { return token, nil },
		identity: kubeobserve.ProfileIdentityConfig{ClusterID: namespace.ClusterID, Origin: kube.Origin, RootCAs: roots,
			Credentials: func(context.Context) (string, error) { return token, nil }, Timeout: time.Second},
		embedded: &loadedAssignmentEmbeddedWorkload{wal: &walauthority.Client{}, effect: workloadEffectConfiguration{Database: database, Kubernetes: kube},
			local: &loadedAssignmentLocalPlan{preparation: preparation}},
	}
	workload.embedded.pin.Target.TargetID = workload.owner.TargetID
	targets := &assignmentDatabaseOwnerTargets{t: t, controller: controller, home: home, scope: scope}
	runtime.Owner.Targets = targets
	runtime.Owner.ControllerID, runtime.Owner.ControllerHomeAccountID = controller, home
	runtime.Owner.InstallationWorkload = dborderbridge.InstallationWorkloadTarget{
		TargetID: workload.owner.TargetID, ComponentID: workload.owner.WorkloadComponentID, RequiredPlatforms: []string{"linux/amd64"},
	}
	physical, err := preparation.assignmentDatabaseVault(scope)
	if err != nil {
		t.Fatal(err)
	}
	runtime.Owner.Registry = dborderowner.Config{Scope: scope, ClusterID: namespace.ClusterID, NamespaceUID: namespace.NamespaceUID,
		EnvironmentScoped: true, Vault: physical, VaultPathPrefix: "database/data/orders"}
	runtime.Owner.CNPG.Writer.Origin, runtime.Owner.CNPG.Writer.CAFile = kube.Origin, kube.CAFile
	runtime.Owner.Admission = assignmentDatabaseTestAdmission(func(context.Context, dborderbridge.SourceOrder) (dborderowner.Admission, []byte, error) {
		t.Fatal("unexpected order admission call")
		return dborderowner.Admission{}, nil, dborderowner.ErrDenied
	})
	_, targetsDigest, _ := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: workload.owner.TargetID}})
	expires := time.Now().Add(20 * time.Second)
	return &assignmentDatabaseOwnerFixture{t: t, workload: workload, scope: scope, targets: targets, token: token,
		cfg: assignmentControllerConfig{InstallationID: scope.InstallationID, Iori: assignmentControllerIori{ControllerID: controller, AccountID: home}},
		session: assignmentDatabaseOwnerSession{Runtime: runtime, ValidUntil: expires,
			ConfirmedScopeEnrollment: dborderbridge.ConfirmedScopeEnrollment{
				Approval: store.WALApproval{Generation: 5, Standby: "sync-replica", Primary: store.Primary{NodeName: "primary"}},
				Binding: dborderbridge.InstallationScopeBinding{Scope: scope, ExpiresAt: expires, Generation: 1, Revision: 2,
					ControllerID: controller, HomeAccountID: home, ClusterID: namespace.ClusterID, VaultAudience: audience,
					ServiceAccountID: "sva00000000000000001", ClientID: "soc00000000000000001",
					SpecDigest: "sha256:" + strings.Repeat("f", 64), TargetsDigest: targetsDigest},
				Enrollment: dborderowner.ScopeEnrollment{Scope: scope, Generation: 1,
					Writer: dborderowner.ScopeLogin{Name: writer, OID: 10}, Reader: dborderowner.ScopeLogin{Name: reader, OID: 20}}}},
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

type assignmentDatabaseTestAdmission func(context.Context, dborderbridge.SourceOrder) (dborderowner.Admission, []byte, error)

func (a assignmentDatabaseTestAdmission) Admit(ctx context.Context, source dborderbridge.SourceOrder) (dborderowner.Admission, []byte, error) {
	return a(ctx, source)
}

func TestAssignmentDatabaseAdmissionBindsCandidateAndLifetime(t *testing.T) {
	f := newAssignmentDatabaseOwnerFixture(t)
	b := f.session.Binding
	source := dborderbridge.SourceOrder{
		Key: dborderowner.Key{Scope: b.Scope, RequestID: "db"}, Class: spec.DatabaseClassPostgresSmall,
		ControllerSubjectID: "service_account:" + b.ControllerID, AssignmentGeneration: b.Generation,
		SpecRevision: b.Revision, SpecDigest: b.SpecDigest, ProtectedTargetsDigest: b.TargetsDigest,
	}
	lifetime, end := context.WithCancel(t.Context())
	defer end()
	calls := 0
	f.session.Runtime.Owner.Admission = assignmentDatabaseTestAdmission(func(ctx context.Context, got dborderbridge.SourceOrder) (dborderowner.Admission, []byte, error) {
		calls++
		until, ok := ctx.Deadline()
		if got != source || !ok || !until.Equal(f.session.ValidUntil) {
			t.Fatalf("admission received a foreign order or deadline: %v", until)
		}
		return dborderowner.Admission{Key: got.Key, Class: got.Class, ControllerSubjectID: got.ControllerSubjectID,
			AssignmentGeneration: got.AssignmentGeneration, SpecRevision: got.SpecRevision, SpecDigest: got.SpecDigest,
			ProtectedTargetsDigest: got.ProtectedTargetsDigest, AttemptID: "00000000-0000-4000-8000-000000000011",
			DecisionID: "00000000-0000-4000-8000-000000000012"}, []byte("fixture proof"), nil
	})
	runtime, err := f.workload.databaseOrderOwnerRuntime(lifetime, f.cfg, f.scope, f.session)
	if err != nil {
		t.Fatal(err)
	}
	admit := runtime.Owner.Admission.Admit
	for _, change := range []func(*dborderbridge.SourceOrder){
		func(order *dborderbridge.SourceOrder) { order.Key.Scope.InstallationID = "foreign" },
		func(order *dborderbridge.SourceOrder) { order.Key.Scope.Address.ProjectID = "foreign" },
		func(order *dborderbridge.SourceOrder) { order.ControllerSubjectID = "service_account:foreign" },
		func(order *dborderbridge.SourceOrder) { order.AssignmentGeneration++ },
		func(order *dborderbridge.SourceOrder) { order.SpecRevision++ },
		func(order *dborderbridge.SourceOrder) { order.SpecDigest = order.ProtectedTargetsDigest },
		func(order *dborderbridge.SourceOrder) { order.ProtectedTargetsDigest = order.SpecDigest },
	} {
		foreign := source
		change(&foreign)
		if value, proof, err := admit(t.Context(), foreign); !errors.Is(err, dborderowner.ErrDenied) || len(proof) != 0 || value != (dborderowner.Admission{}) {
			t.Fatal("foreign candidate reached the signer")
		}
	}
	if value, proof, err := admit(t.Context(), source); err != nil || !source.MatchesAdmission(value) || len(proof) == 0 || calls != 1 {
		t.Fatalf("bound candidate did not reach the signer: %v", err)
	}
	end()
	if value, proof, err := admit(t.Context(), source); !errors.Is(err, dborderowner.ErrUnavailable) || len(proof) != 0 || value != (dborderowner.Admission{}) || calls != 1 {
		t.Fatal("revoked session reached the signer")
	}
	port := runtime.Owner.CNPG.Writer
	if token, err := port.Credentials(t.Context(), port.Namespace, port.Writer); !errors.Is(err, dborderowner.ErrDenied) || token != "" {
		t.Fatal("revoked session returned the writer's projected credential")
	}
	if err := port.VerifyNamespace(t.Context(), dbordereffect.NamespaceTarget{}); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("foreign namespace reached the installation reader")
	}
}

type enrollmentWALFixture struct {
	current   store.WALApproval
	err       error
	confirmed int
}

func (f *enrollmentWALFixture) Open(context.Context, store.Primary) (store.WALApproval, error) {
	return f.current, f.err
}

func (f *enrollmentWALFixture) Confirm(_ context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if approval != f.current || boundary.Primary != approval.Primary || boundary.InsertLSN != "0/1" {
		return dborderowner.ErrInvalid
	}
	f.confirmed++
	return f.err
}

func TestDatabaseWriterPinsReadbackWithoutBypassingLiveWAL(t *testing.T) {
	pin := store.WALApproval{Generation: 3, Standby: "replica-1", Primary: store.Primary{
		NodeName: "primary", Timeline: "00000001", SystemIdentifier: "1", FSYNC: true, FullPageWrites: true,
	}}
	boundary := store.WALBoundary{Primary: pin.Primary, InsertLSN: "0/1"}
	f := &enrollmentWALFixture{current: pin}
	a := assignmentDatabaseSessionWAL{live: f, enrolled: pin}
	ctx := t.Context()
	got, err := a.Open(ctx, pin.Primary)
	if err != nil || got != pin {
		t.Fatalf("did not open the pinned WAL authority: %v", err)
	}
	if err := a.Confirm(ctx, got, boundary); err != nil || f.confirmed != 1 {
		t.Fatalf("did not confirm the current boundary: %v", err)
	}
	for _, change := range []func(*store.WALApproval){
		func(p *store.WALApproval) { p.Generation++ },
		func(p *store.WALApproval) { p.Standby = "replica-2" },
		func(p *store.WALApproval) { p.Primary.Timeline = "00000002" },
		func(p *store.WALApproval) { p.Primary.SystemIdentifier = "2" },
	} {
		f.current = pin
		change(&f.current)
		if approval, err := a.Open(ctx, f.current.Primary); err == nil || approval != (store.WALApproval{}) {
			t.Fatal("writer accepted a replacement WAL authority before a new enrollment")
		}
		if err := a.Confirm(ctx, f.current, boundary); err == nil || f.confirmed != 1 {
			t.Fatal("writer forwarded a foreign approval")
		}
	}
	f.current, f.err = pin, errors.New("authority unavailable")
	if got, err := a.Open(ctx, pin.Primary); !errors.Is(err, f.err) || got != (store.WALApproval{}) {
		t.Fatal("cached enrollment replaced live WAL verification")
	}
	if err := a.Confirm(ctx, pin, boundary); !errors.Is(err, f.err) || f.confirmed != 2 {
		t.Fatal("writer hid a live boundary rejection")
	}
}
