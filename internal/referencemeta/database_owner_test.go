// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package referencemeta

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type databaseDeclarationFunc func(context.Context, DatabaseDeclarationCheck) ([]service.BindingResult, error)

func (f databaseDeclarationFunc) CheckDatabaseDeclarations(ctx context.Context, request DatabaseDeclarationCheck) ([]service.BindingResult, error) {
	return f(ctx, request)
}

type databaseWorkloadFunc func(context.Context, DatabaseWorkloadCheck) (DatabaseWorkloadObservation, error)

func (f databaseWorkloadFunc) ReadApprovedDatabaseBindings(ctx context.Context, request DatabaseWorkloadCheck) (DatabaseWorkloadObservation, error) {
	return f(ctx, request)
}

func databaseOwnerTestDeclarations() []service.BindingQuery {
	return []service.BindingQuery{
		{Address: testAddress, RPC: ioriv1.EnvironmentService_ReplaceSpec_FullMethodName, ComponentID: "web",
			Kind: "database", EnvName: "DATABASE_URL", SourceID: "notes-db", Version: "v1", Key: "dsn"},
		{Address: testAddress, RPC: ioriv1.EnvironmentService_ReplaceSpec_FullMethodName, ComponentID: "web",
			Kind: "database", EnvName: "DATABASE_CA", SourceID: "notes-db", Version: "v1", Key: "ca"},
	}
}

func databaseOwnerTestRuntime(query DatabaseWorkloadQuery) DatabaseWorkloadObservation {
	now := time.Now().UTC()
	reply := databaseWorkloadTestResponse(databaseWorkloadRequest{Query: query}, "", now)
	facts := make([]DatabaseWorkloadBinding, len(reply.Items))
	for i, item := range reply.Items {
		binding := item.Binding
		facts[i] = DatabaseWorkloadBinding{Selector: item.Selector, Vault: vaultkv.Endpoint(binding.Vault),
			Reference: binding.Reference, SourceRevision: binding.SourceRevision, SourceDigest: binding.SourceDigest}
	}
	return DatabaseWorkloadObservation{MeasuredAt: now, ExpiresAt: reply.ExpiresAt, Bindings: facts}
}

func databaseOwnerTestRole(t *testing.T, fixture tlsFixture, uri string, role DatabaseOwnerRole) (DatabaseOwnerPeer, tls.Certificate) {
	t.Helper()
	credentials := fixture.leaf(t, x509.ExtKeyUsageClientAuth, uri)
	leaf, err := x509.ParseCertificate(credentials.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return DatabaseOwnerPeer{URI: uri, SPKISHA256: sha256.Sum256(leaf.RawSubjectPublicKeyInfo), Role: role}, credentials
}

func TestDatabaseWorkloadPreparationRequiresProvisionerAndUnsealedScope(t *testing.T) {
	issuer := newTLSFixture(t)
	provisioner, provisionerCert := databaseOwnerTestRole(t, issuer, "spiffe://iori.example/db-provisioner", DatabaseProvisionerRole)
	verifier, verifierCert := databaseOwnerTestRole(t, issuer, databaseRuntimeCaller, DatabaseVerifierRole)
	preparation := databaseWorkloadTestQuery()
	sealedDigest := preparation.Scope.LaunchPlanDigest
	preparation.Scope.LaunchPlanDigest = ""
	preparation.PrepareSpecDigest = sealedDigest
	var calls atomic.Int32
	config := databaseWorkloadTestConfig()
	handler, err := NewDatabaseOwnerHandler(DatabaseOwnerConfig{
		InstallationID: testInstallation, Peers: []DatabaseOwnerPeer{provisioner, verifier},
		Vault: config.Vault, Mounts: config.Mounts,
		Workload: databaseWorkloadFunc(func(_ context.Context, input DatabaseWorkloadCheck) (DatabaseWorkloadObservation, error) {
			calls.Add(1)
			if input.Peer != provisioner || !reflect.DeepEqual(input.Query, preparation) {
				t.Error("authority received a mixed mode or foreign peer")
			}
			return databaseOwnerTestRuntime(input.Query), nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	config.Owner = issuer.serve(t, ownerIdentity, handler.ServeHTTP)
	for _, tc := range []struct {
		name        string
		certificate tls.Certificate
		launch      string
		spec        string
		want        int
	}{
		{name: "verifier cannot prepare", certificate: verifierCert, spec: preparation.PrepareSpecDigest},
		{name: "mixed scopes are refused", certificate: provisionerCert, launch: sealedDigest, spec: preparation.PrepareSpecDigest},
		{name: "digest required", certificate: provisionerCert},
		{name: "provisioner can prepare", certificate: provisionerCert, spec: preparation.PrepareSpecDigest, want: len(preparation.Selectors)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config.Owner.ClientCertificate = tc.certificate
			client, err := NewDatabaseWorkloadClient(config)
			if err != nil {
				t.Fatal(err)
			}
			query := preparation
			query.Scope.LaunchPlanDigest, query.PrepareSpecDigest = tc.launch, tc.spec
			got, err := client.ReadWorkloadBindings(t.Context(), query)
			if len(got) != tc.want || (tc.want == 0 && !errors.Is(err, access.ErrUnavailable)) || (tc.want > 0 && err != nil) {
				t.Fatalf("got %d bindings with %v, want %d", len(got), err, tc.want)
			}
		})
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("authority received %d calls, want one", got)
	}
}

func TestDatabaseOwnerExistingClientsAndDistinctRoles(t *testing.T) {
	declarations, runtime := databaseOwnerTestDeclarations(), databaseWorkloadTestQuery()
	actor := testActor()
	issuer := newTLSFixture(t)
	declaration, d5Cert := databaseOwnerTestRole(t, issuer, ioriIdentity, DatabaseDeclarationRole)
	provisioner, provisionerCert := databaseOwnerTestRole(t, issuer, "spiffe://iori.example/db-provisioner", DatabaseProvisionerRole)
	verifier, verifierCert := databaseOwnerTestRole(t, issuer, databaseRuntimeCaller, DatabaseVerifierRole)
	var d5Calls, d6Calls atomic.Int32
	config := databaseWorkloadTestConfig()
	handler, err := NewDatabaseOwnerHandler(DatabaseOwnerConfig{
		InstallationID: testInstallation, Peers: []DatabaseOwnerPeer{declaration, provisioner, verifier},
		Vault: config.Vault, Mounts: config.Mounts,
		Declaration: databaseDeclarationFunc(func(_ context.Context, input DatabaseDeclarationCheck) ([]service.BindingResult, error) {
			d5Calls.Add(1)
			wantActor := DatabaseDeclarationActor{SubjectID: actor.SubjectID, ClientID: actor.ClientID,
				AccountID: actor.AccountID, ACRLevel: actor.Level, ExpiresAt: actor.ExpiresAt}
			if input.InstallationID != testInstallation || input.Peer != declaration ||
				input.Actor.SubjectID != wantActor.SubjectID || input.Actor.ClientID != wantActor.ClientID ||
				input.Actor.AccountID != wantActor.AccountID || input.Actor.ACRLevel != wantActor.ACRLevel ||
				!input.Actor.ExpiresAt.Equal(wantActor.ExpiresAt) || !slices.Equal(input.Queries, declarations) {
				t.Error("authority received the wrong D5 actor or logical coordinates")
			}
			return []service.BindingResult{{Query: declarations[0], Available: true}, {Query: declarations[1], Available: true}}, nil
		}),
		Workload: databaseWorkloadFunc(func(_ context.Context, input DatabaseWorkloadCheck) (DatabaseWorkloadObservation, error) {
			d6Calls.Add(1)
			if (input.Peer != provisioner && input.Peer != verifier) || !reflect.DeepEqual(input.Query, runtime) {
				t.Error("authority received the wrong D6 role or exact approved scope")
			}
			return databaseOwnerTestRuntime(input.Query), nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	transport := issuer.serve(t, ownerIdentity, handler.ServeHTTP)
	for _, test := range []struct {
		cert tls.Certificate
		ok   bool
	}{
		{d5Cert, true}, {verifierCert, false},
		{issuer.leaf(t, x509.ExtKeyUsageClientAuth, ioriIdentity), false},
	} {
		transport.ClientCertificate = test.cert
		client, err := NewDatabases(testInstallation, transport, verifierFunc(func(context.Context, access.Actor) error { return nil }))
		if err != nil {
			t.Fatal(err)
		}
		got, err := client.CheckBindings(t.Context(), actor, declarations)
		if test.ok {
			if err != nil || len(got) != 2 || !got[0].Available || !got[1].Available || got[0].Query != declarations[0] || got[1].Query != declarations[1] {
				t.Fatalf("D5 client received %v, %v", got, err)
			}
		} else if got != nil || err == nil {
			t.Fatalf("unbound D5 peer received %v, %v", got, err)
		}
	}
	for _, test := range []struct {
		cert tls.Certificate
		ok   bool
	}{
		{provisionerCert, true}, {verifierCert, true}, {d5Cert, false},
	} {
		transport.ClientCertificate = test.cert
		config.Owner = transport
		client, err := NewDatabaseWorkloadClient(config)
		if err != nil {
			t.Fatal(err)
		}
		got, err := client.ReadWorkloadBindings(t.Context(), runtime)
		if test.ok {
			if err != nil || !reflect.DeepEqual(got, databaseOwnerTestRuntime(runtime).Bindings) {
				t.Fatalf("D6 client received %v, %v", got, err)
			}
		} else if got != nil || err == nil {
			t.Fatalf("unbound D6 peer received %v, %v", got, err)
		}
	}
	if d5Calls.Load() != 1 || d6Calls.Load() != 2 {
		t.Fatalf("unexpected authority calls D5=%d D6=%d", d5Calls.Load(), d6Calls.Load())
	}
}

func TestDatabaseOwnerWorkloadDenialAndAuthorityFailures(t *testing.T) {
	for _, test := range []struct {
		name    string
		change  func(*DatabaseWorkloadObservation) error
		wantErr error
	}{
		{name: "authoritative denial", change: func(o *DatabaseWorkloadObservation) error { o.Bindings = nil; return nil }},
		{name: "registry unavailable", change: func(*DatabaseWorkloadObservation) error { return access.ErrUnavailable }, wantErr: access.ErrUnavailable},
		{name: "partial binding list", change: func(o *DatabaseWorkloadObservation) error { o.Bindings = o.Bindings[:1]; return nil }, wantErr: access.ErrUnavailable},
		{name: "different approved selector", change: func(o *DatabaseWorkloadObservation) error {
			o.Bindings[0].Selector.Key = "ca"
			return nil
		}, wantErr: access.ErrUnavailable},
		{name: "outside installed mount", change: func(o *DatabaseWorkloadObservation) error {
			o.Bindings[0].Vault.KVMount = "iori"
			o.Bindings[0].Reference.Path = "iori/data/app/credentials"
			return nil
		}, wantErr: access.ErrUnavailable},
		{name: "stale authorization", change: func(o *DatabaseWorkloadObservation) error {
			o.MeasuredAt = o.MeasuredAt.Add(-time.Second)
			return nil
		}, wantErr: access.ErrUnavailable},
		{name: "expired evidence", change: func(o *DatabaseWorkloadObservation) error {
			o.ExpiresAt = o.MeasuredAt
			return nil
		}, wantErr: access.ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			issuer := newTLSFixture(t)
			peer, cert := databaseOwnerTestRole(t, issuer, databaseRuntimeCaller, DatabaseVerifierRole)
			config := databaseWorkloadTestConfig()
			handler, err := NewDatabaseOwnerHandler(DatabaseOwnerConfig{
				InstallationID: testInstallation, Peers: []DatabaseOwnerPeer{peer}, Vault: config.Vault, Mounts: config.Mounts,
				Workload: databaseWorkloadFunc(func(_ context.Context, input DatabaseWorkloadCheck) (DatabaseWorkloadObservation, error) {
					observation := databaseOwnerTestRuntime(input.Query)
					err := test.change(&observation)
					return observation, err
				}),
			})
			if err != nil {
				t.Fatal(err)
			}
			config.Owner = issuer.serve(t, ownerIdentity, handler.ServeHTTP)
			config.Owner.ClientCertificate = cert
			client, err := NewDatabaseWorkloadClient(config)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := client.ReadWorkloadBindings(t.Context(), databaseWorkloadTestQuery()); got != nil || !errors.Is(err, test.wantErr) {
				t.Fatalf("D6 denial or bad authority returned %v, %v, want error %v", got, err, test.wantErr)
			}
		})
	}
}

func TestDatabaseOwnerEnvironmentScopedWorkloadReply(t *testing.T) {
	config, query, _ := databaseScopedWorkloadTestObservation()
	issuer := newTLSFixture(t)
	peer, certificate := databaseOwnerTestRole(t, issuer, databaseRuntimeCaller, DatabaseVerifierRole)
	for _, tc := range []struct {
		name string
		edit func(*DatabaseWorkloadObservation)
	}{
		{name: "complete scoped observation"},
		{name: "foreign namespace", edit: func(o *DatabaseWorkloadObservation) { o.Bindings[0].Vault.Namespace = "foreign" }},
		{name: "unproven enrollment", edit: func(o *DatabaseWorkloadObservation) { o.Bindings[0].Enrollment.MountAccessor = "" }},
		{name: "different declared version", edit: func(o *DatabaseWorkloadObservation) { o.Bindings[0].Selector.Version = "rotation~3" }},
		{name: "missing source digest", edit: func(o *DatabaseWorkloadObservation) { o.Bindings[0].SourceDigest = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observed := make(chan DatabaseWorkloadObservation, 1)
			handler, err := NewDatabaseOwnerHandler(DatabaseOwnerConfig{
				InstallationID: testInstallation, Peers: []DatabaseOwnerPeer{peer}, Vault: config.Vault, Mounts: config.Mounts,
				EnvironmentScoped: true,
				Workload: databaseWorkloadFunc(func(_ context.Context, input DatabaseWorkloadCheck) (DatabaseWorkloadObservation, error) {
					if !reflect.DeepEqual(input.Query, query) {
						t.Error("authority did not receive the pinned workload query")
					}
					_, _, observation := databaseScopedWorkloadTestObservation()
					if tc.edit != nil {
						tc.edit(&observation)
					}
					observed <- observation
					return observation, nil
				}),
			})
			if err != nil {
				t.Fatal(err)
			}
			config.Owner = issuer.serve(t, ownerIdentity, handler.ServeHTTP)
			config.Owner.ClientCertificate = certificate
			client, err := NewDatabaseWorkloadClient(config)
			if err != nil {
				t.Fatal(err)
			}
			if tc.edit != nil {
				body, err := encodeDatabaseWorkload(databaseWorkloadRequest{
					Version: databaseWorkloadVersion, RequestID: "5109bf52-d02b-4af5-be60-bf6cefe901b2", Query: query,
				})
				if err != nil {
					t.Fatal(err)
				}
				if raw, status, err := client.owner.PostStatus(t.Context(), body); err != nil || status != http.StatusServiceUnavailable || len(raw) != 0 {
					t.Fatalf("owner returned status %d, %d bytes and error %v", status, len(raw), err)
				}
				return
			}
			got, expiresAt, err := client.ReadWorkloadBindingsWithExpiry(t.Context(), query)
			if err != nil {
				t.Fatal(err)
			}
			want := <-observed
			if !reflect.DeepEqual(got, want.Bindings) || !expiresAt.Equal(want.ExpiresAt) {
				t.Fatalf("lost owner's observation deadline or durable binding: %v, %v", got, expiresAt)
			}
		})
	}
}

func TestDatabaseOwnerDeclarationDenialAndAuthorityFailures(t *testing.T) {
	for _, test := range []struct {
		name    string
		decide  databaseDeclarationFunc
		wantErr error
	}{
		{name: "complete authoritative denial", decide: func(_ context.Context, input DatabaseDeclarationCheck) ([]service.BindingResult, error) {
			return []service.BindingResult{{Query: input.Queries[0]}, {Query: input.Queries[1]}}, nil
		}},
		{name: "partial confirmation", decide: func(_ context.Context, input DatabaseDeclarationCheck) ([]service.BindingResult, error) {
			return []service.BindingResult{{Query: input.Queries[0], Available: true}}, nil
		}, wantErr: access.ErrUnavailable},
		{name: "duplicate confirmation", decide: func(_ context.Context, input DatabaseDeclarationCheck) ([]service.BindingResult, error) {
			return []service.BindingResult{{Query: input.Queries[0], Available: true}, {Query: input.Queries[0], Available: true}}, nil
		}, wantErr: access.ErrUnavailable},
		{name: "proven original-actor rejection", decide: func(context.Context, DatabaseDeclarationCheck) ([]service.BindingResult, error) {
			return nil, access.ErrUnauthenticated
		}, wantErr: access.ErrUnauthenticated},
	} {
		t.Run(test.name, func(t *testing.T) {
			issuer := newTLSFixture(t)
			peer, cert := databaseOwnerTestRole(t, issuer, ioriIdentity, DatabaseDeclarationRole)
			handler, err := NewDatabaseOwnerHandler(DatabaseOwnerConfig{
				InstallationID: testInstallation, Peers: []DatabaseOwnerPeer{peer}, Declaration: test.decide,
			})
			if err != nil {
				t.Fatal(err)
			}
			transport := issuer.serve(t, ownerIdentity, handler.ServeHTTP)
			transport.ClientCertificate = cert
			client, err := NewDatabases(testInstallation, transport, verifierFunc(func(context.Context, access.Actor) error { return nil }))
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.CheckBindings(t.Context(), testActor(), databaseOwnerTestDeclarations())
			if test.wantErr == nil {
				if err != nil || len(got) != 2 || got[0].Available || got[1].Available {
					t.Fatalf("D5 authoritative denial returned %v, %v", got, err)
				}
			} else if got != nil || !errors.Is(err, test.wantErr) {
				t.Fatalf("D5 incomplete or unauthenticated authority returned %v, %v, want %v", got, err, test.wantErr)
			}
		})
	}
}

func TestDatabaseOwnerDeclarationRejectsAmbiguousRequests(t *testing.T) {
	const id = "5109bf52-d02b-4af5-be60-bf6cefe901b2"
	actor := testActor()
	query := databaseOwnerTestDeclarations()[0]
	item, err := makeWireItem(databaseSelector{ComponentID: query.ComponentID, Kind: query.Kind, EnvName: query.EnvName,
		SourceID: query.SourceID, Version: query.Version, Key: query.Key})
	if err != nil {
		t.Fatal(err)
	}
	request := wireRequest[databaseSelector]{
		Version: wireVersion, RequestID: id, Scope: wireScope{InstallationID: testInstallation, Address: wireAddress(query.Address), RPC: query.RPC,
			Actor: wireActor{SubjectID: actor.SubjectID, ClientID: actor.ClientID, AccountID: actor.AccountID, ACRLevel: actor.Level, ExpiresAt: actor.ExpiresAt.Format(time.RFC3339)}},
		Items: []wireItem[databaseSelector]{item},
	}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, batch, ok := decodeDatabaseDeclaration(raw, testInstallation); !ok || !slices.Equal(batch, []service.BindingQuery{query}) {
		t.Fatal("existing D5 encoding did not produce the expected validated query")
	}
	for _, bad := range [][]byte{
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		bytes.Replace(raw, []byte(`"selector":{`), []byte(`"spoofed":true,"selector":{`), 1),
		bytes.Replace(raw, []byte(`"key":"dsn"`), []byte(`"key":"dsn","key":"dsn"`), 1),
		bytes.Replace(raw, []byte(item.ItemID), []byte("not-the-request-item-id"), 1),
		bytes.Replace(raw, []byte(testInstallation), []byte("foreign"), 1),
	} {
		if _, _, _, _, ok := decodeDatabaseDeclaration(bad, testInstallation); ok {
			t.Fatalf("ambiguous schema, selector or installation passed: %s", bad)
		}
	}
	request.Items = append(request.Items, item)
	duplicate, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, ok := decodeDatabaseDeclaration(duplicate, testInstallation); ok {
		t.Fatal("duplicate component and slot passed")
	}
}

func TestDatabaseOwnerWorkloadRequiresCanonicalBody(t *testing.T) {
	issuer := newTLSFixture(t)
	peer, cert := databaseOwnerTestRole(t, issuer, databaseRuntimeCaller, DatabaseVerifierRole)
	var calls atomic.Int32
	config := databaseWorkloadTestConfig()
	handler, err := NewDatabaseOwnerHandler(DatabaseOwnerConfig{
		InstallationID: testInstallation, Peers: []DatabaseOwnerPeer{peer}, Vault: config.Vault, Mounts: config.Mounts,
		Workload: databaseWorkloadFunc(func(_ context.Context, input DatabaseWorkloadCheck) (DatabaseWorkloadObservation, error) {
			calls.Add(1)
			return databaseOwnerTestRuntime(input.Query), nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	transport := issuer.serve(t, ownerIdentity, handler.ServeHTTP)
	transport.ClientCertificate = cert
	transport.Path = DatabaseWorkloadPath
	transport.RequestLimit = databaseWorkloadRequestMax
	transport.ResponseLimit = databaseWorkloadResponseMax
	transport.Timeout = databaseWorkloadBudget
	client, err := ownerhttp.New(transport)
	if err != nil {
		t.Fatal(err)
	}
	body, err := encodeDatabaseWorkload(databaseWorkloadRequest{
		Version: databaseWorkloadVersion, RequestID: "5109bf52-d02b-4af5-be60-bf6cefe901b2", Query: databaseWorkloadTestQuery(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if raw, status, err := client.PostStatus(t.Context(), append(body, '\n')); err != nil || status != http.StatusBadRequest || len(raw) != 0 || calls.Load() != 0 {
		t.Fatalf("noncanonical D6 returned status %d, %d bytes and error %v, authority calls %d", status, len(raw), err, calls.Load())
	}
}
