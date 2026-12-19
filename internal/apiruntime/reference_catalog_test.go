// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestReferenceCatalogSelectsEachInstalledAuthority(t *testing.T) {
	installed := newRuntimeReferences(t, &atomic.Bool{}).owners
	for _, test := range []struct {
		name                        string
		emptyRoutes, emptyDatabases bool
	}{
		{name: "both installed"},
		{name: "only database installed", emptyRoutes: true},
		{name: "only route installed", emptyDatabases: true},
		{name: "both empty", emptyRoutes: true, emptyDatabases: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			refs := *installed
			refs.EmptyRoutes, refs.EmptyDatabases = test.emptyRoutes, test.emptyDatabases
			if refs.EmptyRoutes {
				refs.Routes = ownerhttp.Config{}
			}
			if refs.EmptyDatabases {
				refs.Databases = ownerhttp.Config{}
			}
			routes, bindings, err := refs.open(&access.Kaname{})
			if err != nil {
				t.Fatal(err)
			}
			_, routeOwner := routes.(*referencemeta.RouteClient)
			_, databaseOwner := bindings.(*referencemeta.DatabaseClient)
			if routes == nil || bindings == nil || routeOwner == test.emptyRoutes || databaseOwner == test.emptyDatabases {
				t.Fatalf("wrong authority types %T and %T", routes, bindings)
			}
		})
	}

	databases := installed.Databases
	databases.PeerURI = ""
	if _, _, err := (ReferenceOwners{InstallationID: installed.InstallationID, EmptyRoutes: true, Databases: databases}).open(&access.Kaname{}); err == nil ||
		!strings.Contains(err.Error(), "configure database metadata owner") {
		t.Fatalf("accepted database owner without its identity: %v", err)
	}
	routes := installed.Routes
	routes.RootCAs = nil
	if _, _, err := (ReferenceOwners{InstallationID: installed.InstallationID, Routes: routes, EmptyDatabases: true}).open(&access.Kaname{}); err == nil ||
		!strings.Contains(err.Error(), "configure route metadata owner") {
		t.Fatalf("accepted route owner without trust roots: %v", err)
	}
}

func TestEmptyReferenceCatalogConflictsWithOtherOwnerSources(t *testing.T) {
	cfg := vaultStartupConfig(t)
	cfg.Database = &pgxpool.Config{}
	cfg.Controllers = runtimeProfiles{}
	cfg.PrivateKaname.ServiceAccountClients = map[string]string{"controller-key": "controller"}
	cfg.Preconditions, cfg.Cursors, cfg.VaultKeys, cfg.Registration, cfg.AssignmentProof = runtimeKeys(t)
	cfg.ReferenceOwners.EmptyRoutes, cfg.ReferenceOwners.EmptyDatabases = true, true
	owners, vault := runtimeOwners{}, vaultStartupOwner{}
	authorities := Authorities{
		WAL: runtimeWAL{}, Registration: owners, Reservations: owners, RegistrationFacts: owners,
		VaultRegistration: &runtimeVault{}, Manifests: owners, Assignments: owners, StatusEvidence: owners,
		Vault: VaultAuthorities{Model: vault, Roles: vault, Exchange: vault},
	}
	if err := validate(cfg, authorities); err != nil {
		t.Fatalf("explicitly empty catalogs block preflight: %v", err)
	}
	for _, test := range []struct {
		name   string
		change func(*ReferenceOwners, *Authorities)
		want   string
	}{
		{"route endpoint", func(r *ReferenceOwners, _ *Authorities) { r.Routes.Origin = "https://routes.test" }, "cannot configure an owner"},
		{"database timeout", func(r *ReferenceOwners, _ *Authorities) { r.Databases.Timeout = 1 }, "cannot configure an owner"},
		{"injected reader", func(_ *ReferenceOwners, a *Authorities) { a.Bindings = runtimeReferenceReaders{} }, "one source"},
		{"other installation", func(r *ReferenceOwners, _ *Authorities) { r.InstallationID = "another" }, "same installation"},
	} {
		t.Run(test.name, func(t *testing.T) {
			references, dependencies := *cfg.ReferenceOwners, authorities
			test.change(&references, &dependencies)
			input := cfg
			input.ReferenceOwners = &references
			if err := validate(input, dependencies); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("validate = %v, want %s", err, test.want)
			}
		})
	}
}

func TestEmptyReferenceCatalogsPreserveSpecAndDatabaseOfferAdmission(t *testing.T) {
	address := store.Address{AccountID: runtimeAccount, ProjectID: runtimeProject, ApplicationID: runtimeApp, EnvironmentID: runtimeEnv}
	repository := &emptyCatalogRepository{environment: store.Environment{Address: address, Confirmed: true, CreatedAt: time.Unix(1700000000, 14000)}}
	iam := &emptyCatalogIAM{}
	keys, cursors, vaultKeys, _, _ := runtimeKeys(t)
	owners := runtimeOwners{}
	rules := service.SpecRules{CurrentVersion: spec.Version4, Normalize: spec.NormalizeV1, SelectWriteVersion: spec.WriteVersion,
		OffersDatabase: func(_ context.Context, _ access.Actor, observed store.Address, version time.Time, rpc, class string) (time.Time, error) {
			if !iam.allowOffer {
				return time.Time{}, nil
			}
			if observed != address || !version.Equal(time.Unix(1700000000, 0)) || rpc != ioriv1.EnvironmentService_ValidateSpec_FullMethodName || class != spec.DatabaseClassPostgresSmall {
				t.Fatal("offer was requested for a different Environment, RPC or class")
			}
			return time.Now().Add(time.Second), nil
		}}
	svc, err := service.New(repository, iam, owners, owners, keys, rules)
	if err != nil {
		t.Fatal(err)
	}
	refs := ReferenceOwners{InstallationID: "runtime", EmptyRoutes: true, EmptyDatabases: true}
	routes, bindings, err := refs.open(&access.Kaname{})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithRouteReferences(routes)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithBindingReferences(bindings)
	if err != nil {
		t.Fatal(err)
	}
	vault := &emptyCatalogVault{}
	svc, err = svc.WithVaultResources(repository, vault, vault, vaultKeys, cursors)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name, binding                string
		route, order, offer, denyIAM bool
		code                         codes.Code
		source                       apierror.DependencySource
		orderChecks, vaultReads      int
	}{
		{name: "no references", code: codes.OK},
		{name: "route reference", route: true, code: codes.Unavailable, source: apierror.SourceRouteResolver},
		{name: "database reference", binding: "database", code: codes.Unavailable, source: apierror.SourceDatabaseResolver},
		{name: "local config", binding: "config", code: codes.OK, vaultReads: 1},
		{name: "local secret", binding: "secret", code: codes.OK, vaultReads: 1},
		{name: "unoffered database order", order: true, code: codes.PermissionDenied, orderChecks: 1},
		{name: "database order without permission", order: true, offer: true, denyIAM: true, code: codes.PermissionDenied, orderChecks: 1},
		{name: "offered and allowed database order", order: true, offer: true, code: codes.OK, orderChecks: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			var declaration ioriv1.ApplicationSpec
			if err := protojson.Unmarshal([]byte(runtimeReferenceDeclaration), &declaration); err != nil {
				t.Fatal(err)
			}
			component := declaration.Components[0]
			if !test.route {
				component.Route = nil
			}
			switch test.binding {
			case "config":
				component.Bindings = []*ioriv1.EnvBinding{{
					Kind: "config", EnvName: "LOG_LEVEL", Ref: &ioriv1.ExternalRef{Id: "icf-00000000000000001", Version: "1"}, Key: "level",
				}}
			case "secret":
				component.Bindings = []*ioriv1.EnvBinding{{
					Kind: "secret", EnvName: "SECRET", Ref: &ioriv1.ExternalRef{Id: "ise-00000000000000001", Version: "1"}, Key: "token",
				}}
			case "":
				component.Bindings = nil
			}
			if test.order {
				declaration.SchemaVersion = "2"
				declaration.DatabaseRequests = []*ioriv1.DatabaseRequest{{Id: "primary", Class: spec.DatabaseClassPostgresSmall}}
			}
			*iam = emptyCatalogIAM{allowOffer: test.offer, denyOrder: test.denyIAM}
			vault.reads = 0
			actor := access.Actor{SubjectID: "user:runtime", AccountID: runtimeAccount, ClientID: "runtime-client"}
			ctx := service.WithAttempt(t.Context(), actor, "test", "", store.PublicAudience)
			response, err := svc.ValidateSpec(ctx, &ioriv1.ValidateSpecRequest{EnvironmentId: runtimeEnv, Spec: &declaration})
			if status.Code(err) != test.code || apierror.SourceOf(err) != test.source ||
				(test.code == codes.OK && !response.GetValid()) || (err != nil && response != nil) {
				t.Fatalf("ValidateSpec = %v, %v, want %s from %q", response, err, test.code, test.source)
			}
			if iam.writeChecks != 1 || iam.orderChecks != test.orderChecks || vault.reads != test.vaultReads {
				t.Fatalf("write checks %d, order checks %d, Vault reads %d", iam.writeChecks, iam.orderChecks, vault.reads)
			}
		})
	}
}

type emptyCatalogRepository struct {
	service.Repository
	service.VaultRepository
	environment store.Environment
}

func (r *emptyCatalogRepository) GetEnvironment(context.Context, string) (store.Environment, error) {
	return r.environment, nil
}

func (r *emptyCatalogRepository) ReadEnvironment(context.Context, store.Address) (store.Environment, *store.Snapshot, error) {
	return r.environment, nil, nil
}

func (r *emptyCatalogRepository) ReadVaultItem(_ context.Context, address store.Address, kind, id string, version int64) (*store.VaultItem, error) {
	return &store.VaultItem{Address: address, Kind: kind, ID: id, Version: version, Keys: []string{"level", "token"},
		SourceVersion: "2026-01-01T00:00:00Z", Path: "local-vault"}, nil
}

type emptyCatalogIAM struct {
	access.Authority
	allowOffer, denyOrder    bool
	writeChecks, orderChecks int
}

func (a *emptyCatalogIAM) Check(_ context.Context, _ access.Actor, _, relation string) (bool, error) {
	switch relation {
	case "v_writespec":
		a.writeChecks++
	case "v_requestdatabase":
		a.orderChecks++
		return !a.denyOrder, nil
	}
	return true, nil
}

type emptyCatalogVault struct {
	service.VaultTransport
	reads int
}

func (f *emptyCatalogVault) Path(vaultkv.Target) (string, error) { return "local-vault", nil }

func (f *emptyCatalogVault) HasKey(context.Context, vaultkv.Access, vaultkv.Target, string) (bool, error) {
	f.reads++
	return true, nil
}

func (*emptyCatalogVault) CheckVaultRegistration(_ context.Context, query service.VaultRegistrationQuery) (
	service.VaultRegistrationQuery, service.VaultRegistrationState, error,
) {
	return query, service.VaultRegistered, nil
}
