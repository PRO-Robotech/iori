//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestDatabaseMetadataProviderPinsTargetAndPhysicalVault(t *testing.T) {
	f := newDatabaseMetadataProviderFixture(t)
	resolved, err := f.open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer resolved.Close()
	pin := f.session.Selection
	wantRegistry := dborderowner.Config{Scope: pin.Scope, ClusterID: pin.ClusterID, NamespaceUID: f.session.ProviderNamespaceUID,
		Vault: pin.Vault, VaultPathPrefix: f.session.VaultPathPrefix, EnvironmentScoped: true}
	if f.opens != 1 || resolved.Database != f.database || resolved.Registry.Scope != wantRegistry.Scope ||
		resolved.Registry.ClusterID != wantRegistry.ClusterID || resolved.Registry.NamespaceUID != wantRegistry.NamespaceUID ||
		resolved.Registry.Vault != wantRegistry.Vault || resolved.Registry.VaultPathPrefix != wantRegistry.VaultPathPrefix ||
		!resolved.Registry.EnvironmentScoped || !readOnlyDatabaseMetadataRegistry(resolved.Registry) ||
		resolved.Options != (dborderowner.MetadataOptions{EnvironmentScoped: true, PrimaryVault: f.directory.primary}) ||
		!resolved.ValidUntil.Equal(f.session.ValidUntil) || resolved.Confirm(t.Context()) != nil || f.confirmations != 1 {
		t.Fatalf("provider session was not pinned: %+v", resolved.Registry)
	}

	f.session.ValidUntil = f.snapshot.until.Add(time.Minute)
	resolved, err = f.open(t.Context())
	if err != nil || !resolved.ValidUntil.Equal(f.snapshot.until) {
		t.Fatalf("target expiry did not bound the provider: %v", err)
	}
	resolved.Close()

	for _, mutate := range []func(*dborderowner.Scope){
		func(s *dborderowner.Scope) { s.InstallationID = "other-installation" },
		func(s *dborderowner.Scope) { s.Address.AccountID = "acc00000000000000002" },
		func(s *dborderowner.Scope) { s.Address.ProjectID = "prj00000000000000002" },
		func(s *dborderowner.Scope) { s.Address.ApplicationID = "iap-00000000000000002" },
		func(s *dborderowner.Scope) { s.Address.EnvironmentID = "ien-00000000000000002" },
	} {
		foreign := pin.Scope
		mutate(&foreign)
		vault, err := f.directory.physicalVault(foreign)
		if err != nil || vault.Namespace == "" || vault.Namespace == pin.Vault.Namespace {
			t.Fatalf("different registered selector reused the namespace: %+v, %v", foreign, err)
		}
		vault.Namespace = pin.Vault.Namespace
		if vault != pin.Vault {
			t.Fatal("changing logical scope changed installed endpoint coordinates")
		}
	}
}

func TestDatabaseMetadataProviderRejectsSessionMismatchesAndKeepsClose(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*DatabaseProviderSession)
	}{
		{"scope", func(s *DatabaseProviderSession) { s.Selection.Scope = metadataDispatchScope("acc00000000000000002") }},
		{"target", func(s *DatabaseProviderSession) { s.Selection.TargetID = "foreign" }},
		{"cluster", func(s *DatabaseProviderSession) { s.Selection.ClusterID = "foreign" }},
		{"component", func(s *DatabaseProviderSession) { s.Selection.ComponentID = "foreign" }},
		{"service account", func(s *DatabaseProviderSession) { s.Selection.ServiceAccountID = "sva00000000000000002" }},
		{"client", func(s *DatabaseProviderSession) { s.Selection.ClientID = "soc00000000000000002" }},
		{"generation", func(s *DatabaseProviderSession) { s.Selection.AssignmentGeneration++ }},
		{"revision", func(s *DatabaseProviderSession) { s.Selection.SpecRevision++ }},
		{"spec digest", func(s *DatabaseProviderSession) { s.Selection.SpecDigest = foreignDatabaseProfileDigest }},
		{"endpoint", func(s *DatabaseProviderSession) { s.Selection.Vault.Origin = "https://other.example" }},
		{"mount", func(s *DatabaseProviderSession) { s.Selection.Vault.KVMount = "foreign" }},
		{"namespace", func(s *DatabaseProviderSession) { s.Selection.Vault.Namespace = "" }},
		{"auth mode", func(s *DatabaseProviderSession) { s.Selection.Vault.AuthMode = vaultkv.AuthKanameJWT }},
		{"provider namespace UID", func(s *DatabaseProviderSession) { s.ProviderNamespaceUID = "foreign" }},
		{"native namespace ID", func(s *DatabaseProviderSession) { s.Enrollment.NamespaceID = "root" }},
		{"mount accessor", func(s *DatabaseProviderSession) { s.Enrollment.MountAccessor = "root" }},
		{"provider generation", func(s *DatabaseProviderSession) { s.Enrollment.Generation = "root" }},
		{"prefix on another mount", func(s *DatabaseProviderSession) { s.VaultPathPrefix = "other/data/orders" }},
		{"prefix on metadata path", func(s *DatabaseProviderSession) { s.VaultPathPrefix = "database/metadata/orders" }},
		{"empty relative prefix", func(s *DatabaseProviderSession) { s.VaultPathPrefix = "database/data/" }},
		{"traversal in prefix", func(s *DatabaseProviderSession) { s.VaultPathPrefix = "database/data/orders/../foreign" }},
		{"expired session", func(s *DatabaseProviderSession) { s.ValidUntil = time.Now().Add(-time.Second) }},
		{"missing probe", func(s *DatabaseProviderSession) { s.Probe = nil }},
		{"missing issuer", func(s *DatabaseProviderSession) { s.Issue = nil }},
		{"missing confirm", func(s *DatabaseProviderSession) { s.Confirm = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDatabaseMetadataProviderFixture(t)
			tc.edit(&f.session)
			f.requireRejectedSession(t.Context(), dborderowner.ErrUnavailable)
		})
	}
	for _, failure := range []error{dborderowner.ErrNotFound, errors.New("provider transport failure")} {
		f := newDatabaseMetadataProviderFixture(t)
		f.openError = failure
		want := dborderowner.ErrUnavailable
		if errors.Is(failure, dborderowner.ErrNotFound) {
			want = dborderowner.ErrNotFound
		}
		f.requireRejectedSession(t.Context(), want)
	}
	f := newDatabaseMetadataProviderFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	provider := f.directory.provider
	f.directory.provider = func(ctx context.Context, selection DatabaseProviderSelection) (DatabaseProviderSession, error) {
		session, err := provider(ctx, selection)
		cancel()
		return session, err
	}
	f.requireRejectedSession(ctx, dborderowner.ErrUnavailable)
}

func TestDatabaseMetadataProviderRejectsInvalidSetupBeforeOpening(t *testing.T) {
	for _, edit := range []func(*databaseMetadataDirectory){
		func(d *databaseMetadataDirectory) { d.primary.Namespace = "foreign" },
		func(d *databaseMetadataDirectory) { d.primary.Origin = "http://openbao.example" },
		func(d *databaseMetadataDirectory) { d.primary.AuthMode = vaultkv.AuthKanameJWT },
		func(d *databaseMetadataDirectory) { d.mount = d.primary.KVMount },
		func(d *databaseMetadataDirectory) { d.mount = d.primary.KVMount + "/database" },
		func(d *databaseMetadataDirectory) { d.mount = "sys/other" },
		func(d *databaseMetadataDirectory) { d.component = "" },
		func(d *databaseMetadataDirectory) { d.targetID = "" },
		func(d *databaseMetadataDirectory) { d.cluster = "" },
	} {
		f := newDatabaseMetadataProviderFixture(t)
		edit(&f.directory)
		resolved, err := f.directory.resolve(t.Context(), f.snapshot.scope)
		if !errors.Is(err, dborderowner.ErrInvalid) || resolved.Close != nil || f.opens != 0 {
			t.Fatalf("invalid installed configuration reached the provider: %v", err)
		}
	}
	f := newDatabaseMetadataProviderFixture(t)
	f.directory.cluster = "other-cluster"
	if resolved, err := f.open(t.Context()); !errors.Is(err, dborderowner.ErrUnavailable) || resolved.Close != nil || f.opens != 0 {
		t.Fatalf("different workload principal cluster reached the provider: %v", err)
	}
}

func TestDatabaseMetadataProviderBoundsProbeAndExactSubkeysIssuer(t *testing.T) {
	f := newDatabaseMetadataProviderFixture(t)
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(15*time.Second))
	defer cancel()
	deadline, _ := ctx.Deadline()
	read := f.bindingRead()
	var probes, issues int
	probeExpiry := f.session.ValidUntil
	f.session.Probe = func(ctx context.Context, scope dborderowner.Scope, class string) (time.Time, error) {
		probes++
		if got, _ := ctx.Deadline(); !got.Equal(deadline) || scope != read.Scope || class != spec.DatabaseClassPostgresSmall {
			t.Fatal("probe escaped the exact request deadline and selector")
		}
		return probeExpiry, nil
	}
	credential := dborderowner.OpenBaoBindingCredential{Read: read, Enrollment: f.session.Enrollment, Token: "read-only", ExpiresAt: deadline}
	f.session.Issue = func(ctx context.Context, got dborderowner.OpenBaoBindingRead) (dborderowner.OpenBaoBindingCredential, error) {
		issues++
		if until, _ := ctx.Deadline(); !until.Equal(deadline) || got != read {
			t.Fatal("issuer escaped the exact request deadline and selector")
		}
		return credential, nil
	}
	resolved, err := f.open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer resolved.Close()
	if got, err := resolved.Probe(ctx, read.Scope, spec.DatabaseClassPostgresSmall); err != nil || !got.Equal(deadline) {
		t.Fatalf("offer did not expire at request deadline: %v, %v", got, err)
	}
	probeExpiry = time.Time{}
	if got, err := resolved.Probe(ctx, read.Scope, spec.DatabaseClassPostgresSmall); err != nil || !got.IsZero() {
		t.Fatalf("zero probe expiry did not preserve absence: %v, %v", got, err)
	}
	probeExpiry = time.Now().Add(-time.Second)
	if got, err := resolved.Probe(ctx, read.Scope, spec.DatabaseClassPostgresSmall); !errors.Is(err, dborderowner.ErrUnavailable) || !got.IsZero() {
		t.Fatalf("expired offer escaped: %v, %v", got, err)
	}
	foreign := metadataDispatchScope("acc00000000000000002")
	if _, err := resolved.Probe(ctx, foreign, spec.DatabaseClassPostgresSmall); !errors.Is(err, dborderowner.ErrUnavailable) || probes != 3 {
		t.Fatalf("foreign scope reached probe: %v, %d calls", err, probes)
	}
	for _, change := range []func(*dborderowner.OpenBaoBindingRead){
		func(v *dborderowner.OpenBaoBindingRead) { v.Scope = foreign },
		func(v *dborderowner.OpenBaoBindingRead) { v.Vault.Namespace = "" },
		func(v *dborderowner.OpenBaoBindingRead) { v.Vault.KVMount = "foreign" },
		func(v *dborderowner.OpenBaoBindingRead) { v.Version = "2" },
		func(v *dborderowner.OpenBaoBindingRead) { v.Path = "database/data/orders/" + f.sourceID() },
		func(v *dborderowner.OpenBaoBindingRead) { v.Path = "database/subkeys/orders-other/" + f.sourceID() },
		func(v *dborderowner.OpenBaoBindingRead) { v.Path = "database/subkeys/orders/../" + f.sourceID() },
		func(v *dborderowner.OpenBaoBindingRead) { v.Path = "database/subkeys/orders/%2e%2e/" + f.sourceID() },
		func(v *dborderowner.OpenBaoBindingRead) { v.Path += "/child" },
	} {
		forged := read
		change(&forged)
		if got, err := resolved.Issue(ctx, forged); got != (dborderowner.OpenBaoBindingCredential{}) || !errors.Is(err, dborderowner.ErrUnavailable) || issues != 0 {
			t.Fatalf("foreign subkeys read reached issuer: %+v, %v", forged, err)
		}
	}
	if got, err := resolved.Issue(ctx, read); err != nil || got != credential {
		t.Fatalf("exact subkeys read did not get its credential: %v", err)
	}
	for _, edit := range []func(*dborderowner.OpenBaoBindingCredential){
		func(c *dborderowner.OpenBaoBindingCredential) { c.Read.Scope = foreign },
		func(c *dborderowner.OpenBaoBindingCredential) { c.Read.Version = "2" },
		func(c *dborderowner.OpenBaoBindingCredential) { c.Enrollment.MountAccessor = "kv_other" },
		func(c *dborderowner.OpenBaoBindingCredential) { c.Enrollment.NamespaceID = "other" },
		func(c *dborderowner.OpenBaoBindingCredential) {
			c.Enrollment.Generation = "00000000-0000-4000-8000-000000000004"
		},
		func(c *dborderowner.OpenBaoBindingCredential) { c.ExpiresAt = deadline.Add(time.Nanosecond) },
		func(c *dborderowner.OpenBaoBindingCredential) { c.ExpiresAt = time.Now().Add(-time.Second) },
	} {
		untouched := credential
		edit(&credential)
		if got, err := resolved.Issue(ctx, read); got != (dborderowner.OpenBaoBindingCredential{}) || !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("mismatched credential escaped: %v", err)
		}
		credential = untouched
	}
}

func TestDatabaseMetadataProviderConfirmsAfterReadBeforeDispatchReturns(t *testing.T) {
	for _, scenario := range []string{"active", "withdrawn provider", "rotated target", "failed opening"} {
		t.Run(scenario, func(t *testing.T) {
			f := newDatabaseMetadataProviderFixture(t)
			mount := f.directory.primary
			mount.KVMount = f.directory.mount
			scope := f.snapshot.scope
			var read, closed bool
			f.session.Confirm = func(ctx context.Context, got DatabaseProviderSelection, enrollment databaseidentity.OpenBaoEnrollment) error {
				f.confirmations++
				if !read || closed || got != f.selection || enrollment != f.session.Enrollment {
					t.Fatal("session confirmation was outside the read lifetime or used different pins")
				}
				if scenario == "withdrawn provider" {
					return dborderowner.ErrNotFound
				}
				if scenario == "rotated target" {
					f.target.LiveWorkloadIdentity.ClientId = "soc00000000000000002"
				}
				return nil
			}
			if scenario == "failed opening" {
				f.session.VaultPathPrefix = "foreign/data/orders"
			}
			dispatch := databaseMetadataDispatch{installation: scope.InstallationID, environmentScoped: true,
				primaryMount: f.directory.primary.KVMount, vault: mount, slots: make(chan struct{}, 1),
				resolve: func(ctx context.Context, asked dborderowner.Scope) (DatabaseMetadataScope, error) {
					if asked != scope {
						t.Fatal("foreign scope dispatched")
					}
					return f.open(ctx)
				},
				open: func(opened context.Context, _ DatabaseMetadataScope) (databaseMetadataAuthorities, error) {
					authority := databaseMetadataProviderOffer(func(ctx context.Context, _ referencemeta.DatabaseOfferCheck) (referencemeta.DatabaseOfferObservation, error) {
						if until, ok := ctx.Deadline(); !ok || !until.Equal(f.session.ValidUntil) || ctx.Err() != nil || opened.Err() != nil {
							t.Fatal("read not bounded by the live session used to open the provider")
						}
						read = true
						return referencemeta.DatabaseOfferObservation{Available: true, ExpiresAt: time.Now().Add(time.Minute)}, nil
					})
					return databaseMetadataAuthorities{offers: authority, close: func() {
						if opened.Err() == nil {
							t.Fatal("provider context still active during teardown")
						}
						closed = true
					}}, nil
				},
			}
			offer, err := dispatch.CheckDatabaseOffer(t.Context(), referencemeta.DatabaseOfferCheck{
				InstallationID: scope.InstallationID, Address: scope.Address,
				Peer:  referencemeta.DatabaseOwnerPeer{Role: referencemeta.DatabaseDeclarationRole},
				Actor: referencemeta.DatabaseDeclarationActor{AccountID: scope.Address.AccountID, ExpiresAt: time.Now().Add(time.Minute)},
			})
			if scenario == "active" {
				if err != nil || !offer.Available || !offer.ExpiresAt.Equal(f.session.ValidUntil) {
					t.Fatalf("confirmed result=%+v, err=%v", offer, err)
				}
			} else if !errors.Is(err, dborderowner.ErrUnavailable) || offer.Available {
				t.Fatalf("unconfirmed result=%+v, err=%v", offer, err)
			}
			wantRead := scenario != "failed opening"
			if read != wantRead || closed != wantRead || (f.confirmations == 1) != wantRead || f.closes != 1 || len(dispatch.slots) != 0 {
				t.Fatalf("request resources were not released: read=%t closed=%t confirms=%d provider closes=%d slots=%d",
					read, closed, f.confirmations, f.closes, len(dispatch.slots))
			}
		})
	}
}

type databaseMetadataProviderOffer func(context.Context, referencemeta.DatabaseOfferCheck) (referencemeta.DatabaseOfferObservation, error)

func (o databaseMetadataProviderOffer) CheckDatabaseOffer(ctx context.Context, q referencemeta.DatabaseOfferCheck) (referencemeta.DatabaseOfferObservation, error) {
	return o(ctx, q)
}

type databaseMetadataProviderFixture struct {
	t                            *testing.T
	directory                    databaseMetadataDirectory
	snapshot                     *databaseDirectorySnapshot
	target                       *ioriv1.ControllerTarget
	session                      DatabaseProviderSession
	selection                    DatabaseProviderSelection
	database                     *pgxpool.Config
	openError                    error
	opens, closes, confirmations int
}

func newDatabaseMetadataProviderFixture(t *testing.T) *databaseMetadataProviderFixture {
	t.Helper()
	snapshot, target, _ := newDirectorySnapshot(t)
	if _, err := snapshot.confirm(t.Context(), snapshot.scope); err != nil {
		t.Fatal(err)
	}
	db, err := pgxpool.ParseConfig("postgresql://metadata@postgres.example:5432/iori")
	if err != nil {
		t.Fatal(err)
	}
	scope := snapshot.scope
	a := scope.Address
	physical := metadataDispatchVault()
	physical.Namespace = databaseidentity.OpenBaoNamespace(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
	primary := metadataDispatchVault()
	primary.KVMount = "iori-kv"
	f := &databaseMetadataProviderFixture{t: t, snapshot: snapshot, target: target, database: db,
		selection: DatabaseProviderSelection{Scope: scope, TargetID: "installed", ClusterID: target.LiveWorkloadIdentity.ClusterId,
			ComponentID: target.Current.Spec.Components[0].ComponentId, ServiceAccountID: target.LiveWorkloadIdentity.ServiceAccountId,
			ClientID: target.LiveWorkloadIdentity.ClientId, AssignmentGeneration: 1, SpecRevision: 1,
			SpecDigest: target.Current.SpecDigest, Vault: physical}}
	f.session = DatabaseProviderSession{Selection: f.selection, VaultPathPrefix: "database/data/orders",
		ProviderNamespaceUID: "00000000-0000-4000-8000-000000000002", ValidUntil: snapshot.until.Add(-20 * time.Second),
		Enrollment: databaseidentity.OpenBaoEnrollment{Generation: "00000000-0000-4000-8000-000000000003", NamespaceID: "provider", MountAccessor: "kv_provider"},
		Probe:      func(context.Context, dborderowner.Scope, string) (time.Time, error) { return time.Time{}, nil },
		Issue: func(context.Context, dborderowner.OpenBaoBindingRead) (dborderowner.OpenBaoBindingCredential, error) {
			return dborderowner.OpenBaoBindingCredential{}, dborderowner.ErrUnavailable
		},
		Confirm: func(ctx context.Context, got DatabaseProviderSelection, enrollment databaseidentity.OpenBaoEnrollment) error {
			f.confirmations++
			if got != f.selection || enrollment != f.session.Enrollment || ctx.Err() != nil {
				t.Fatal("confirmation received foreign pins")
			}
			return nil
		}, Close: func() { f.closes++ },
	}
	f.directory = databaseMetadataDirectory{primary: primary, mount: physical.KVMount, component: f.selection.ComponentID,
		targetID: f.selection.TargetID, cluster: f.selection.ClusterID, read: snapshot.read,
		provider: func(ctx context.Context, got DatabaseProviderSelection) (DatabaseProviderSession, error) {
			f.opens++
			if deadline, ok := ctx.Deadline(); !ok || deadline.After(snapshot.until) || got != f.selection {
				t.Fatalf("provider received mismatched selection or deadline: %+v, deadline %v", got, deadline)
			}
			return f.session, f.openError
		},
	}
	return f
}

func (f *databaseMetadataProviderFixture) open(ctx context.Context) (DatabaseMetadataScope, error) {
	f.t.Helper()
	physical, err := f.directory.physicalVault(f.snapshot.scope)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.directory.openProvider(ctx, f.snapshot, f.database, physical)
}

func (f *databaseMetadataProviderFixture) requireRejectedSession(ctx context.Context, want error) {
	f.t.Helper()
	resolved, err := f.open(ctx)
	if !errors.Is(err, want) || f.opens != 1 || resolved.Close == nil || resolved.Database != nil ||
		resolved.Probe != nil || resolved.Issue != nil || resolved.Confirm != nil || f.closes != 0 {
		f.t.Fatalf("provider mismatch was not rejected with cleanup: opens=%d closes=%d err=%v", f.opens, f.closes, err)
	}
	resolved.Close()
	if f.closes != 1 {
		f.t.Fatal("rejected provider session was not closed")
	}
}

func (f *databaseMetadataProviderFixture) sourceID() string {
	s := f.snapshot.scope
	a := s.Address
	return databaseidentity.SourceID(s.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, "first")
}

func (f *databaseMetadataProviderFixture) bindingRead() dborderowner.OpenBaoBindingRead {
	return dborderowner.OpenBaoBindingRead{Scope: f.snapshot.scope, Vault: f.selection.Vault,
		Path: "database/subkeys/orders/" + f.sourceID(), Version: "1"}
}
