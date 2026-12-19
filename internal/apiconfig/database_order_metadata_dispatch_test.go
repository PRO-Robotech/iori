// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func metadataDispatchScope(account string) dborderowner.Scope {
	return dborderowner.Scope{InstallationID: "installation", Address: store.Address{
		AccountID: account, ProjectID: "prj00000000000000001", ApplicationID: "iap-00000000000000001",
		EnvironmentID: "ien-00000000000000001",
	}}
}

func metadataDispatchVault() vaultkv.Endpoint {
	return vaultkv.Endpoint{Origin: "https://openbao.example", KVMount: "database", AuthMode: vaultkv.AuthProtectedOAuth}
}

type metadataDispatchAuthority struct{ scope dborderowner.Scope }

func (a metadataDispatchAuthority) CheckDatabaseOffer(_ context.Context, q referencemeta.DatabaseOfferCheck) (referencemeta.DatabaseOfferObservation, error) {
	return referencemeta.DatabaseOfferObservation{Available: q.Address == a.scope.Address, ExpiresAt: time.Now().Add(time.Second)}, nil
}

func (a metadataDispatchAuthority) CheckDatabaseDeclarations(_ context.Context, q referencemeta.DatabaseDeclarationCheck) ([]service.BindingResult, error) {
	result := make([]service.BindingResult, len(q.Queries))
	for i, query := range q.Queries {
		result[i] = service.BindingResult{Query: query, Available: query.Address == a.scope.Address}
	}
	return result, nil
}

func (a metadataDispatchAuthority) ReadApprovedDatabaseBindings(_ context.Context, q referencemeta.DatabaseWorkloadCheck) (referencemeta.DatabaseWorkloadObservation, error) {
	started := time.Now()
	if q.Query.Scope.AccountID != a.scope.Address.AccountID {
		return referencemeta.DatabaseWorkloadObservation{}, dborderowner.ErrUnavailable
	}
	return referencemeta.DatabaseWorkloadObservation{
		MeasuredAt: started, ExpiresAt: started.Add(time.Second), Bindings: []referencemeta.DatabaseWorkloadBinding{{}},
	}, nil
}

func TestDatabaseMetadataDispatchSeparatesAccountsAndClosesScopes(t *testing.T) {
	first := metadataDispatchScope("acc00000000000000001")
	second := metadataDispatchScope("acc00000000000000002")
	vault := metadataDispatchVault()
	var events []string
	dispatch := databaseMetadataDispatch{
		installation: first.InstallationID, vault: vault, slots: make(chan struct{}, 1),
		resolve: func(_ context.Context, scope dborderowner.Scope) (DatabaseMetadataScope, error) {
			events = append(events, "resolve "+scope.Address.AccountID)
			return DatabaseMetadataScope{
				Registry: dborderowner.Config{Scope: scope, Vault: vault},
				Close:    func() { events = append(events, "release "+scope.Address.AccountID) },
			}, nil
		},
		open: func(_ context.Context, cfg DatabaseMetadataScope) (databaseMetadataAuthorities, error) {
			scope := cfg.Registry.Scope
			events = append(events, "open "+scope.Address.AccountID)
			authority := metadataDispatchAuthority{scope: scope}
			return databaseMetadataAuthorities{declaration: authority, workload: authority, offers: authority,
				close: func() { events = append(events, "close "+scope.Address.AccountID) }}, nil
		},
	}
	for _, scope := range []dborderowner.Scope{first, second} {
		peer := referencemeta.DatabaseOwnerPeer{Role: referencemeta.DatabaseDeclarationRole}
		actor := referencemeta.DatabaseDeclarationActor{AccountID: scope.Address.AccountID, ExpiresAt: time.Now().Add(time.Second)}
		offer, err := dispatch.CheckDatabaseOffer(t.Context(), referencemeta.DatabaseOfferCheck{
			InstallationID: scope.InstallationID, Address: scope.Address, Peer: peer, Actor: actor,
		})
		if err != nil || !offer.Available {
			t.Fatalf("offer for %s = %+v, %v", scope.Address.AccountID, offer, err)
		}
		query := service.BindingQuery{Address: scope.Address, Kind: "database"}
		declaration := referencemeta.DatabaseDeclarationCheck{
			InstallationID: scope.InstallationID, Peer: peer, Actor: actor, Queries: []service.BindingQuery{query},
		}
		bindings, err := dispatch.CheckDatabaseDeclarations(t.Context(), declaration)
		if err != nil || len(bindings) != 1 || !bindings[0].Available {
			t.Fatalf("declaration for %s = %+v, %v", scope.Address.AccountID, bindings, err)
		}
		workload := metadataDispatchWorkload(scope)
		read, err := dispatch.ReadApprovedDatabaseBindings(t.Context(), workload)
		if err != nil || len(read.Bindings) != 1 {
			t.Fatalf("workload for %s = %+v, %v", scope.Address.AccountID, read, err)
		}
	}
	var want []string
	for _, scope := range []dborderowner.Scope{first, second} {
		id := scope.Address.AccountID
		for range 3 {
			want = append(want, "resolve "+id, "open "+id, "close "+id, "release "+id)
		}
	}
	if !slices.Equal(events, want) {
		t.Fatalf("scope lifecycle = %v, want %v", events, want)
	}
	crossed := referencemeta.DatabaseDeclarationCheck{
		InstallationID: first.InstallationID, Peer: referencemeta.DatabaseOwnerPeer{Role: referencemeta.DatabaseDeclarationRole},
		Actor:   referencemeta.DatabaseDeclarationActor{AccountID: first.Address.AccountID, ExpiresAt: time.Now().Add(time.Second)},
		Queries: []service.BindingQuery{{Address: first.Address, Kind: "database"}, {Address: second.Address, Kind: "database"}},
	}
	result, err := dispatch.CheckDatabaseDeclarations(t.Context(), crossed)
	if err != nil || len(result) != 2 || result[0].Available || result[1].Available {
		t.Fatalf("crossed declaration was not denied in full: %+v, %v", result, err)
	}
	offer, err := dispatch.CheckDatabaseOffer(t.Context(), referencemeta.DatabaseOfferCheck{
		InstallationID: second.InstallationID, Address: second.Address, Peer: crossed.Peer, Actor: crossed.Actor,
	})
	if err != nil || offer.Available || len(events) != len(want) {
		t.Fatalf("crossed account reached scoped resolution: %+v, %v", offer, err)
	}
}

func TestDatabaseMetadataDispatchEmptyRegistryAndFailedOpen(t *testing.T) {
	scope := metadataDispatchScope("acc00000000000000001")
	foreign := metadataDispatchScope("acc00000000000000002")
	vault := metadataDispatchVault()
	injected := errors.New("scope dependency unavailable")
	for _, tc := range []struct {
		name       string
		resolveErr error
		openErr    error
		registry   dborderowner.Config
		wantOpen   int
		wantErr    error
	}{
		{name: "empty registry", resolveErr: dborderowner.ErrNotFound},
		{name: "resolver error", resolveErr: injected, wantErr: dborderowner.ErrUnavailable},
		{name: "substituted account", registry: dborderowner.Config{Scope: foreign, Vault: vault}, wantErr: dborderowner.ErrUnavailable},
		{name: "substituted Vault", registry: dborderowner.Config{Scope: scope}, wantErr: dborderowner.ErrUnavailable},
		{name: "failed SQL open", registry: dborderowner.Config{Scope: scope, Vault: vault}, openErr: injected, wantOpen: 1, wantErr: dborderowner.ErrUnavailable},
		{name: "missing SQL role is a dependency failure", registry: dborderowner.Config{Scope: scope, Vault: vault}, openErr: dborderowner.ErrNotFound, wantOpen: 1, wantErr: dborderowner.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opens, releases := 0, 0
			dispatch := databaseMetadataDispatch{
				installation: scope.InstallationID, vault: vault, slots: make(chan struct{}, 1),
				resolve: func(context.Context, dborderowner.Scope) (DatabaseMetadataScope, error) {
					return DatabaseMetadataScope{Registry: tc.registry, Close: func() { releases++ }}, tc.resolveErr
				},
				open: func(context.Context, DatabaseMetadataScope) (databaseMetadataAuthorities, error) {
					opens++
					return databaseMetadataAuthorities{}, tc.openErr
				},
			}
			offer, err := dispatch.CheckDatabaseOffer(t.Context(), referencemeta.DatabaseOfferCheck{
				InstallationID: scope.InstallationID, Address: scope.Address,
				Actor: referencemeta.DatabaseDeclarationActor{ExpiresAt: time.Now().Add(time.Second)},
				Peer:  referencemeta.DatabaseOwnerPeer{Role: referencemeta.DatabaseDeclarationRole},
			})
			if offer.Available || !errors.Is(err, tc.wantErr) || opens != tc.wantOpen || releases != 1 || len(dispatch.slots) != 0 {
				t.Fatalf("offer = %+v, %v, opens=%d releases=%d active=%d", offer, err, opens, releases, len(dispatch.slots))
			}
		})
	}
}

func metadataDispatchWorkload(scope dborderowner.Scope) referencemeta.DatabaseWorkloadCheck {
	a := scope.Address
	const uid = "00000000-0000-4000-8000-000000000001"
	const digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	return referencemeta.DatabaseWorkloadCheck{
		Peer: referencemeta.DatabaseOwnerPeer{Role: referencemeta.DatabaseVerifierRole},
		Query: referencemeta.DatabaseWorkloadQuery{Scope: workloaddelivery.Scope{
			InstallationID: scope.InstallationID, ClusterID: "cluster", AccountID: a.AccountID, ProjectID: a.ProjectID,
			ApplicationID: a.ApplicationID, EnvironmentID: a.EnvironmentID, ComponentID: "worker",
			NamespaceUID: uid, ServiceAccountUID: uid, ProfileID: "profile", ProfileDigest: digest,
			LaunchPlanDigest: digest, AssignmentGeneration: "1", Revision: "1",
		}},
	}
}

type blockingMetadataOffer struct{ started chan struct{} }

func (o blockingMetadataOffer) CheckDatabaseOffer(ctx context.Context, _ referencemeta.DatabaseOfferCheck) (referencemeta.DatabaseOfferObservation, error) {
	close(o.started)
	<-ctx.Done()
	return referencemeta.DatabaseOfferObservation{}, dborderowner.ErrUnavailable
}

func TestDatabaseMetadataDispatchBoundsConcurrentScopesAndClosesOnCancellation(t *testing.T) {
	scope := metadataDispatchScope("acc00000000000000001")
	vault := metadataDispatchVault()
	started := make(chan struct{})
	var events []string
	resolutions := 0
	dispatch := databaseMetadataDispatch{
		installation: scope.InstallationID, vault: vault, slots: make(chan struct{}, 1),
		resolve: func(_ context.Context, scope dborderowner.Scope) (DatabaseMetadataScope, error) {
			resolutions++
			return DatabaseMetadataScope{Registry: dborderowner.Config{Scope: scope, Vault: vault},
				Close: func() { events = append(events, "release scope") }}, nil
		},
		open: func(context.Context, DatabaseMetadataScope) (databaseMetadataAuthorities, error) {
			return databaseMetadataAuthorities{offers: blockingMetadataOffer{started: started},
				close: func() { events = append(events, "close SQL") }}, nil
		},
	}
	offer := referencemeta.DatabaseOfferCheck{
		InstallationID: scope.InstallationID, Address: scope.Address,
		Actor: referencemeta.DatabaseDeclarationActor{ExpiresAt: time.Now().Add(3 * time.Second)},
		Peer:  referencemeta.DatabaseOwnerPeer{Role: referencemeta.DatabaseDeclarationRole},
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := dispatch.CheckDatabaseOffer(ctx, offer)
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first offer did not reach its scoped authority")
	}
	if _, err := dispatch.CheckDatabaseOffer(t.Context(), offer); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("concurrent over-capacity offer failed open: %v", err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("cancelled offer returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled offer retained its scoped resources")
	}
	want := []string{"close SQL", "release scope"}
	if resolutions != 1 || !slices.Equal(events, want) || len(dispatch.slots) != 0 {
		t.Fatalf("resolutions=%d, scope lifecycle=%v, active=%d", resolutions, events, len(dispatch.slots))
	}
}

// The first ReplaceSpec has no workload target. A missing or negative
// preflight must never fall back to an assigned runtime.
func TestEnvironmentOffersNeverOpenWorkloadMetadata(t *testing.T) {
	scope := metadataDispatchScope("acc00000000000000001")
	q := referencemeta.DatabaseOfferCheck{
		InstallationID: scope.InstallationID, Address: scope.Address, EnvironmentVersion: time.Unix(1700000000, 0),
		Peer:  referencemeta.DatabaseOwnerPeer{Role: referencemeta.DatabaseDeclarationRole},
		Actor: referencemeta.DatabaseDeclarationActor{AccountID: scope.Address.AccountID, ExpiresAt: time.Now().Add(time.Minute)},
	}
	dispatch := databaseMetadataDispatch{installation: scope.InstallationID, environmentScoped: true, slots: make(chan struct{}, 1),
		resolve: func(context.Context, dborderowner.Scope) (DatabaseMetadataScope, error) {
			t.Fatal("offer requested a running workload")
			return DatabaseMetadataScope{}, dborderowner.ErrUnavailable
		},
	}
	if _, err := dispatch.CheckDatabaseOffer(t.Context(), q); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatal("missing provider did not fail closed")
	}
	dispatch.preflight = metadataDispatchAuthority{scope: scope}
	if got, err := dispatch.CheckDatabaseOffer(t.Context(), q); err != nil || !got.Available || len(dispatch.slots) != 0 {
		t.Fatal("first spec was not offered without a workload or leaked a slot", err)
	}
	dispatch.slots <- struct{}{}
	if _, err := dispatch.CheckDatabaseOffer(t.Context(), q); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatal("preflight ignored shared capacity limit")
	}
}
