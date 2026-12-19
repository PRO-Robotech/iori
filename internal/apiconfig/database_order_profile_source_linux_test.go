//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestNativeDatabaseProfileConfirmsTargetAndWALAroundProviderRead(t *testing.T) {
	f := newNativeProviderSourceFixture(t)
	profile, err := f.read(t.Context(), f.selection)
	if err != nil || profile.Enrollment != f.observation.Enrollment || profile.ProviderNamespaceUID != f.session.ProviderNamespaceUID ||
		!profile.ValidUntil.Equal(f.observation.ValidUntil) {
		t.Fatalf("profile lost the confirmed native pins or deadline: %+v, %v", profile, err)
	}
	if want := []string{"resolve", "target", "wal", "provider", "wal", "target"}; !slices.Equal(f.calls, want) {
		t.Fatalf("expected independent pre/post checks: %v", f.calls)
	}
}

func TestNativeDatabaseProfileRequiresTheCurrentAssignmentAndProvider(t *testing.T) {
	for _, tc := range []struct {
		name  string
		edit  func(*nativeProviderSourceFixture)
		calls []string
	}{
		{"different target", func(f *nativeProviderSourceFixture) { f.selection.TargetID = "other" }, []string{"resolve"}},
		{"different component", func(f *nativeProviderSourceFixture) { f.selection.ComponentID = "other" }, []string{"resolve"}},
		{"different cluster", func(f *nativeProviderSourceFixture) { f.selection.ClusterID = "other" }, []string{"resolve"}},
		{"different Vault", func(f *nativeProviderSourceFixture) { f.selection.Vault.KVMount = "other" }, []string{"resolve"}},
		{"different service account", func(f *nativeProviderSourceFixture) {
			f.selection.ServiceAccountID = "sva00000000000000002"
		}, []string{"resolve", "target"}},
		{"different client", func(f *nativeProviderSourceFixture) {
			f.selection.ClientID = "soc00000000000000002"
		}, []string{"resolve", "target"}},
		{"different generation", func(f *nativeProviderSourceFixture) { f.selection.AssignmentGeneration++ }, []string{"resolve", "target"}},
		{"different revision", func(f *nativeProviderSourceFixture) { f.selection.SpecRevision++ }, []string{"resolve", "target"}},
		{"different spec", func(f *nativeProviderSourceFixture) {
			f.selection.SpecDigest = "sha256:" + strings.Repeat("b", 64)
		}, []string{"resolve", "target"}},
		{"inactive assignment", func(f *nativeProviderSourceFixture) {
			f.target.Target.Mode = "pending_barrier"
		}, []string{"resolve", "target"}},
		{"different live audience", func(f *nativeProviderSourceFixture) {
			f.target.LiveWorkloadIdentity.Audience = "urn:foreign"
		}, []string{"resolve", "target"}},
		{"expired federation", func(f *nativeProviderSourceFixture) {
			f.target.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(-time.Second))
		}, []string{"resolve", "target"}},
		{"first WAL rejected", func(f *nativeProviderSourceFixture) { f.failWAL = 1 }, []string{"resolve", "target", "wal"}},
		{"second WAL rejected", func(f *nativeProviderSourceFixture) { f.failWAL = 2 }, []string{"resolve", "target", "wal", "provider", "wal"}},
		{"expired provider", func(f *nativeProviderSourceFixture) {
			f.observation.ValidUntil = time.Now().Add(-time.Second)
		}, []string{"resolve", "target", "wal", "provider"}},
		{"invalid provider enrollment", func(f *nativeProviderSourceFixture) {
			f.observation.Enrollment.NamespaceID = "root"
		}, []string{"resolve", "target", "wal", "provider"}},
		{"controller home changed", func(f *nativeProviderSourceFixture) {
			f.afterProvider = func() { f.home = "foreign" }
		}, []string{"resolve", "target", "wal", "provider", "wal"}},
		{"live client changed during provider check", func(f *nativeProviderSourceFixture) {
			f.afterProvider = func() { f.target.LiveWorkloadIdentity.ClientId = "soc00000000000000002" }
		}, []string{"resolve", "target", "wal", "provider", "wal", "target"}},
		{"revision changed during provider check", func(f *nativeProviderSourceFixture) {
			f.afterProvider = func() {
				f.target.Target.Revision = proto.Int64(f.target.Target.GetRevision() + 1)
				f.target.Current.Revision++
			}
		}, []string{"resolve", "target", "wal", "provider", "wal", "target"}},
		{"identity expiry changed during provider check", func(f *nativeProviderSourceFixture) {
			f.afterProvider = func() { f.target.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(time.Minute)) }
		}, []string{"resolve", "target", "wal", "provider", "wal", "target"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newNativeProviderSourceFixture(t)
			tc.edit(f)
			profile, err := f.read(t.Context(), f.selection)
			if !errors.Is(err, dborderowner.ErrUnavailable) || profile != (databaseProviderProfile{}) || !slices.Equal(f.calls, tc.calls) {
				t.Fatalf("unexpected profile, error, or calls: %+v, %v, %v", profile, err, f.calls)
			}
		})
	}
}

func TestNativeDatabaseProfileOnlyResolvesTheRequestedEnrolledScope(t *testing.T) {
	f := newNativeProviderSourceFixture(t)
	foreign := f.selection
	foreign.Scope.InstallationID = "foreign"
	if _, err := f.read(t.Context(), foreign); !errors.Is(err, dborderowner.ErrInvalid) || len(f.calls) != 0 {
		t.Fatalf("foreign installation reached the resolver: %v, %v", err, f.calls)
	}

	foreign = f.selection
	foreign.Scope.Address.AccountID = "another-tenant"
	a := foreign.Scope.Address
	foreign.Vault.Namespace = databaseidentity.OpenBaoNamespace(foreign.Scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
	if _, err := f.read(t.Context(), foreign); !errors.Is(err, dborderowner.ErrNotFound) || !slices.Equal(f.calls, []string{"resolve"}) {
		t.Fatalf("an unresolved scope reached the enrolled writer: %v, %v", err, f.calls)
	}
}

type nativeProviderSourceFixture struct {
	t             *testing.T
	selection     DatabaseProviderSelection
	session       dborderbridge.NativeDatabaseProviderProfileSession
	read          databaseProviderProfileRead
	target        *ioriv1.ControllerTarget
	home          string
	calls         []string
	walCalls      int
	failWAL       int
	afterProvider func()
	observation   dborderbridge.NativeDatabaseProviderObservation
}

func (f *nativeProviderSourceFixture) BoundController() (string, string) {
	return "installed-controller", f.home
}

func (f *nativeProviderSourceFixture) GetTarget(ctx context.Context, environment string) (*ioriv1.ControllerTarget, error) {
	f.t.Helper()
	f.calls = append(f.calls, "target")
	if environment != f.session.Scope.Address.EnvironmentID {
		f.t.Fatalf("writer asked for the wrong Environment: %s", environment)
	}
	return proto.CloneOf(f.target), ctx.Err()
}

func newNativeProviderSourceFixture(t *testing.T) *nativeProviderSourceFixture {
	t.Helper()
	selection := directoryWireSelection()
	normalized, err := spec.NormalizeV1(&ioriv1.ApplicationSpec{SchemaVersion: "2",
		DatabaseRequests: []*ioriv1.DatabaseRequest{{Id: "primary", Class: spec.DatabaseClassPostgresSmall}},
		Components: []*ioriv1.ComponentSpec{{ComponentId: selection.ComponentID,
			Kind: "worker", Image: "registry.example/worker@" + selection.SpecDigest}},
	}, spec.Version4)
	if err != nil {
		t.Fatal(err)
	}
	selection.SpecDigest = normalized.Digest
	inventory := []store.FenceTarget{{Kind: "workloads", TargetID: selection.TargetID}}
	_, inventoryDigest, ok := store.CanonicalFenceTargets(inventory)
	if !ok {
		t.Fatal("invalid installed workload inventory")
	}
	a := selection.Scope.Address
	native := directoryWireProfile(time.Now().Add(2 * time.Second))
	const audience = "urn:iori:vault:workload"
	f := &nativeProviderSourceFixture{
		t: t, selection: selection, home: "installation-home",
		observation: dborderbridge.NativeDatabaseProviderObservation{Enrollment: native.Enrollment, ValidUntil: native.ValidUntil},
		target: &ioriv1.ControllerTarget{
			Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: selection.AssignmentGeneration,
				Revision: proto.Int64(selection.SpecRevision), Address: &ioriv1.EnvironmentAddress{
					AccountId: a.AccountID, ProjectId: a.ProjectID, ApplicationId: a.ApplicationID, EnvironmentId: a.EnvironmentID}},
			Current: &ioriv1.SpecSnapshot{Revision: selection.SpecRevision, NormalizationVersion: spec.Version4, Spec: normalized.Spec,
				SpecDigest: normalized.Digest, ComponentFingerprints: []*ioriv1.ComponentFingerprint{{ComponentId: selection.ComponentID,
					Fingerprint: normalized.ComponentFingerprints[selection.ComponentID]}}},
			PlanState: "usable", ProtectedTargetsDigest: inventoryDigest,
			ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: selection.TargetID}},
			TrustedBuildState: &ioriv1.TrustedBuildState{Mode: "base", AssignmentGeneration: 1,
				RequiredPlatforms: []string{"linux/amd64"}, TransitionOpen: proto.Bool(false)},
			LiveWorkloadIdentity: &ioriv1.LiveWorkloadIdentity{ClusterId: selection.ClusterID, Audience: audience,
				ServiceAccountId: selection.ServiceAccountID, ClientId: selection.ClientID,
				ExpiresAt: timestamppb.New(time.Now().Add(time.Minute))},
		},
	}
	target := dborderbridge.InstallationRegistry{
		InstallationID: selection.Scope.InstallationID, ControllerID: "installed-controller", HomeAccountID: f.home,
		ClusterID: selection.ClusterID, VaultAudience: audience, Targets: f,
		Workload: dborderbridge.InstallationWorkloadTarget{TargetID: selection.TargetID, ComponentID: selection.ComponentID,
			RequiredPlatforms: []string{"linux/amd64"}},
	}
	f.session = dborderbridge.NativeDatabaseProviderProfileSession{
		Scope: selection.Scope, TargetID: selection.TargetID, ComponentID: selection.ComponentID, ClusterID: selection.ClusterID,
		ProviderNamespaceUID: native.ProviderNamespaceUID, VaultAudience: audience, Vault: selection.Vault, ReadTarget: target.ReadTarget,
		ConfirmWriter: func(ctx context.Context, scope dborderowner.Scope) error {
			f.calls = append(f.calls, "wal")
			f.walCalls++
			if scope != selection.Scope || f.walCalls == f.failWAL {
				return dborderowner.ErrUnavailable
			}
			return ctx.Err()
		},
		ReadProvider: func(ctx context.Context) (dborderbridge.NativeDatabaseProviderObservation, error) {
			f.calls = append(f.calls, "provider")
			if f.afterProvider != nil {
				f.afterProvider()
			}
			return f.observation, ctx.Err()
		},
	}
	f.read, err = newNativeDatabaseProviderProfileRead(selection.Scope.InstallationID,
		func(ctx context.Context, scope dborderowner.Scope) (dborderbridge.NativeDatabaseProviderProfileSession, error) {
			f.calls = append(f.calls, "resolve")
			if scope != selection.Scope {
				return dborderbridge.NativeDatabaseProviderProfileSession{}, dborderowner.ErrNotFound
			}
			return f.session, ctx.Err()
		})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestNativeDatabaseProfileAndOfferUseOneEnrolledWriter(t *testing.T) {
	f := newNativeProviderSourceFixture(t)
	var probes, targets atomic.Int32
	target := f.session.ReadTarget
	f.session.ReadTarget = func(ctx context.Context, scope dborderowner.Scope) (*ioriv1.ControllerTarget, error) {
		targets.Add(1)
		return target(ctx, scope)
	}
	probe := func(ctx context.Context, scope dborderowner.Scope, class string) (time.Time, error) {
		probes.Add(1)
		if scope != f.session.Scope || class != spec.DatabaseClassPostgresSmall {
			t.Error("unrelated tenant or class reached the scoped writer")
		}
		return time.Now().Add(time.Second), ctx.Err()
	}
	_, transport, _, _ := directoryWireTLS(t, func(config NativeDatabaseProviderRuntime) http.Handler {
		for _, audience := range []string{"", "different-audience"} {
			config.VaultAudience = audience
			if _, err := databaseWriterDirectoryHandler(config, probe, f.session); !errors.Is(err, dborderowner.ErrInvalid) {
				t.Fatal("writer accepted an unenrolled audience")
			}
		}
		config.VaultAudience = f.session.VaultAudience
		handler, err := databaseWriterDirectoryHandler(config, probe, f.session)
		if err != nil {
			t.Fatal(err)
		}
		return handler
	})
	read, err := newDatabaseProviderProfileClient(f.session.Scope.InstallationID, transport)
	if err != nil {
		t.Fatal(err)
	}
	testOffer := func(scope dborderowner.Scope) bool {
		t.Helper()
		offer, err := NewDatabaseProviderProbeClient(scope, transport)
		if err != nil {
			t.Fatal(err)
		}
		until, err := offer(t.Context(), scope, spec.DatabaseClassPostgresSmall)
		return err == nil && time.Now().Before(until)
	}
	if !testOffer(f.session.Scope) || targets.Load() != 0 {
		t.Fatal("the offer should not depend on reading an assigned workload")
	}
	profile, err := read(t.Context(), f.selection)
	if err != nil || profile.Enrollment != f.observation.Enrollment || targets.Load() != 2 {
		t.Fatalf("writer did not independently confirm the profile: %v", err)
	}
	other := f.selection
	other.Scope.Address.ApplicationID = "iap-00000000000000002"
	a := other.Scope.Address
	other.Vault.Namespace = databaseidentity.OpenBaoNamespace(other.Scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
	if !validDatabaseProviderProfileSelection(other.Scope.InstallationID, other) || other.Scope == f.selection.Scope {
		t.Fatal("invalid cross-scope test fixture")
	}
	if _, err := read(t.Context(), other); err == nil || testOffer(other.Scope) || probes.Load() != 1 || targets.Load() != 2 {
		t.Fatal("an unrelated Environment reached the enrolled writer")
	}
}
