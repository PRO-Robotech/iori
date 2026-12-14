// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package referencemeta

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	testInstallation = "installation-1"
	ownerIdentity    = "spiffe://owners.example/d5/metadata"
	ioriIdentity     = "spiffe://iori.example/api"
)

var testAddress = store.Address{
	AccountID: "account-1", ProjectID: "project-1", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg",
}

type verifierFunc func(context.Context, access.Actor) error

func (v verifierFunc) Revalidate(ctx context.Context, actor access.Actor) error { return v(ctx, actor) }

func TestReferenceMetadataMutualTLSAndScope(t *testing.T) {
	actor := testActor()
	var verifies, routeCalls, dbCalls atomic.Int32
	verifier := verifierFunc(func(_ context.Context, original access.Actor) error {
		if original != actor {
			t.Error("revalidation received another actor")
		}
		verifies.Add(1)
		return nil
	})
	fixture := newTLSFixture(t)
	configuration := fixture.serve(t, ownerIdentity, func(w http.ResponseWriter, r *http.Request) {
		if verifies.Load()%2 != 1 {
			t.Error("the metadata request escaped before revalidation")
		}
		switch r.URL.Path {
		case RoutePath:
			routeCalls.Add(1)
			request, ok := readTestRequest[routeSelector](t, r, actor, ioriv1.EnvironmentService_ValidateSpec_FullMethodName)
			if !ok || len(request.Items) != 1 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			expected := sha256.Sum256([]byte(`{"componentId":"web","routeId":"route-1","routeVersion":"r2"}`))
			if request.Items[0].ItemID != base64.RawURLEncoding.EncodeToString(expected[:]) ||
				request.Items[0].Selector != (routeSelector{"web", "route-1", "r2"}) {
				t.Error("owner request did not target the exact route selector")
			}
			writeTestResponse(w, wireResponse[routeSelector]{
				Version: request.Version, RequestID: request.RequestID, Scope: request.Scope,
				Items: []wireResult[routeSelector]{{wireItem: request.Items[0], Result: confirmed, HTTPS: new(true), WebCompatible: new(false)}},
			})
		case DatabasePath:
			dbCalls.Add(1)
			request, ok := readTestRequest[databaseSelector](t, r, actor, ioriv1.EnvironmentService_ReplaceSpec_FullMethodName)
			if !ok || len(request.Items) != 2 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			expected := sha256.Sum256([]byte(`{"componentId":"web","kind":"database","envName":"DATABASE_URL","sourceId":"db-1","version":"v1","key":"dsn"}`))
			if request.Items[0].ItemID != base64.RawURLEncoding.EncodeToString(expected[:]) ||
				request.Items[0].Selector != (databaseSelector{"web", "database", "DATABASE_URL", "db-1", "v1", "dsn"}) ||
				request.Items[1].Selector != (databaseSelector{"web", "database", "DATABASE_PORT", "db-1", "v2", "port"}) {
				t.Error("owner request lost a coordinate of the database selectors")
			}
			writeTestResponse(w, wireResponse[databaseSelector]{
				Version: request.Version, RequestID: request.RequestID, Scope: request.Scope,
				Items: []wireResult[databaseSelector]{
					{wireItem: request.Items[1], Result: missingOrMismatch}, {wireItem: request.Items[0], Result: confirmed},
				},
			})
		default:
			t.Error("request reached an unexpected owner endpoint")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	routes, err := NewRoutes(testInstallation, configuration, verifier)
	if err != nil {
		t.Fatal(err)
	}
	query := testRoute()
	resolved, err := routes.CheckRoutes(t.Context(), actor, []service.RouteQuery{query})
	if err != nil || len(resolved) != 1 || resolved[0] != (service.RouteResult{Query: query, Available: true, HTTPS: true}) {
		t.Fatalf("route returned the wrong coordinate or capability, error %v", err)
	}
	databases, err := NewDatabases(testInstallation, configuration, verifier)
	if err != nil {
		t.Fatal(err)
	}
	queries := testBindings()
	bindings, err := databases.CheckBindings(t.Context(), actor, queries)
	if err != nil || len(bindings) != 2 || bindings[0] != (service.BindingResult{Query: queries[0], Available: true}) ||
		bindings[1] != (service.BindingResult{Query: queries[1], Available: false}) {
		t.Fatalf("database result was not ordered and bound to the original calls, error %v", err)
	}
	if verifies.Load() != 4 || routeCalls.Load() != 1 || dbCalls.Load() != 1 {
		t.Fatalf("revalidations %d, route requests %d, database requests %d", verifies.Load(), routeCalls.Load(), dbCalls.Load())
	}
}

func TestRouteMetadataChecksMaximumBatchInOneExchange(t *testing.T) {
	const count = 32
	actor := testActor()
	queries := make([]service.RouteQuery, count)
	for i := range queries {
		queries[i] = testRoute()
		queries[i].ComponentID = fmt.Sprintf("component-%02d", i)
		queries[i].RouteID = fmt.Sprintf("route-%02d", i)
	}
	var checks, calls atomic.Int32
	config := newTLSFixture(t).serve(t, ownerIdentity, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		request, ok := readTestRequest[routeSelector](t, r, actor, queries[0].RPC)
		if !ok || r.URL.Path != RoutePath || len(request.Items) != count || checks.Load() != 1 {
			t.Error("owner did not receive one complete route batch following revalidation")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reversed := make([]wireResult[routeSelector], count)
		for i, item := range request.Items {
			if item.Selector != (routeSelector{queries[i].ComponentID, queries[i].RouteID, queries[i].RouteVersion}) {
				t.Errorf("incorrect selector for route %d", i)
			}
			result := wireResult[routeSelector]{wireItem: item, Result: confirmed, HTTPS: new(true), WebCompatible: new(i%2 == 0)}
			if i == count-1 {
				result = wireResult[routeSelector]{wireItem: item, Result: missingOrMismatch}
			}
			reversed[count-1-i] = result
		}
		writeTestResponse(w, wireResponse[routeSelector]{
			Version: request.Version, RequestID: request.RequestID, Scope: request.Scope, Items: reversed,
		})
	})
	client, err := NewRoutes(testInstallation, config, verifierFunc(func(_ context.Context, got access.Actor) error {
		checks.Add(1)
		if got != actor {
			t.Error("revalidation received a different actor")
		}
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	results, err := client.CheckRoutes(t.Context(), actor, queries)
	if err != nil || len(results) != count || calls.Load() != 1 || checks.Load() != 2 {
		t.Fatalf("route batch size %d, owner calls %d, verification calls %d, error %v", len(results), calls.Load(), checks.Load(), err)
	}
	for i, result := range results {
		available := i < count-1
		if want := (service.RouteResult{Query: queries[i], Available: available, HTTPS: available, WebCompatible: available && i%2 == 0}); result != want {
			t.Errorf("route %d did not retain its exact decision", i)
		}
	}
	checks.Store(0)
	calls.Store(0)
	mixed := []service.RouteQuery{queries[0], queries[1]}
	mixed[1].RPC = ioriv1.EnvironmentService_ReplaceSpec_FullMethodName
	for _, invalid := range [][]service.RouteQuery{nil, append(queries, queries[0]), {queries[0], queries[0]}, mixed} {
		if results, err := client.CheckRoutes(t.Context(), actor, invalid); results != nil || !errors.Is(err, access.ErrUnavailable) {
			t.Fatalf("invalid route batch reached a decision, count %d, error %v", len(invalid), err)
		}
	}
	if checks.Load() != 0 || calls.Load() != 0 {
		t.Fatalf("invalid route batch reached revalidation or owner, owner calls %d, verification calls %d", calls.Load(), checks.Load())
	}
}

func TestReferenceMetadataRejectsInexactOwnerReplies(t *testing.T) {
	actor := testActor()
	fixture := newTLSFixture(t)
	for _, test := range []struct {
		name   string
		change func(*wireResponse[routeSelector])
		raw    func([]byte) []byte
	}{
		{name: "different request", change: func(p *wireResponse[routeSelector]) { p.RequestID = uuid.NewString() }},
		{name: "different version", change: func(p *wireResponse[routeSelector]) { p.Version++ }},
		{name: "different installation", change: func(p *wireResponse[routeSelector]) { p.Scope.InstallationID += "-other" }},
		{name: "different account", change: func(p *wireResponse[routeSelector]) { p.Scope.Address.AccountID += "-other" }},
		{name: "different project", change: func(p *wireResponse[routeSelector]) { p.Scope.Address.ProjectID += "-other" }},
		{name: "different application", change: func(p *wireResponse[routeSelector]) { p.Scope.Address.ApplicationID = "iap-1123456789abcdefg" }},
		{name: "different environment", change: func(p *wireResponse[routeSelector]) { p.Scope.Address.EnvironmentID = "ien-1123456789abcdefg" }},
		{name: "different RPC", change: func(p *wireResponse[routeSelector]) {
			p.Scope.RPC = ioriv1.EnvironmentService_ReplaceSpec_FullMethodName
		}},
		{name: "different actor", change: func(p *wireResponse[routeSelector]) { p.Scope.Actor.SubjectID += "-other" }},
		{name: "different client", change: func(p *wireResponse[routeSelector]) { p.Scope.Actor.ClientID += "-other" }},
		{name: "different active account", change: func(p *wireResponse[routeSelector]) { p.Scope.Actor.AccountID += "-other" }},
		{name: "different ACR", change: func(p *wireResponse[routeSelector]) { p.Scope.Actor.ACRLevel = 1 }},
		{name: "different expiry", change: func(p *wireResponse[routeSelector]) {
			p.Scope.Actor.ExpiresAt = actor.ExpiresAt.Add(time.Second).Format(time.RFC3339)
		}},
		{name: "different component", change: func(p *wireResponse[routeSelector]) { p.Items[0].Selector.ComponentID = "other" }},
		{name: "different route", change: func(p *wireResponse[routeSelector]) { p.Items[0].Selector.RouteID += "-other" }},
		{name: "different route revision", change: func(p *wireResponse[routeSelector]) { p.Items[0].Selector.RouteVersion += "-other" }},
		{name: "different item ID", change: func(p *wireResponse[routeSelector]) { p.Items[0].ItemID += "-other" }},
		{name: "capabilities missing", change: func(p *wireResponse[routeSelector]) { p.Items[0].HTTPS = nil }},
		{name: "capabilities accompany denial", change: func(p *wireResponse[routeSelector]) { p.Items[0].Result = missingOrMismatch }},
		{name: "unknown outcome", change: func(p *wireResponse[routeSelector]) { p.Items[0].Result = "present" }},
		{name: "duplicate scope field", raw: func(p []byte) []byte {
			return bytes.Replace(p, []byte(`"accountId":"account-1"`), []byte(`"accountId":"wrong","accountId":"account-1"`), 1)
		}},
		{name: "unknown response field", raw: func(p []byte) []byte {
			return bytes.Replace(p, []byte(`"https":true`), []byte(`"https":true,"value":"secret"`), 1)
		}},
		{name: "wrong field case", raw: func(p []byte) []byte {
			return bytes.Replace(p, []byte(`"https":true`), []byte(`"HTTPS":true`), 1)
		}},
		{name: "null capability", raw: func(p []byte) []byte {
			return bytes.Replace(p, []byte(`"https":true`), []byte(`"https":null`), 1)
		}},
		{name: "trailing document", raw: func(p []byte) []byte { return append(p, []byte(`{}`)...) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			var checks atomic.Int32
			config := fixture.serve(t, ownerIdentity, func(w http.ResponseWriter, r *http.Request) {
				request, ok := readTestRequest[routeSelector](t, r, actor, ioriv1.EnvironmentService_ValidateSpec_FullMethodName)
				if !ok || len(request.Items) != 1 {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				response := wireResponse[routeSelector]{
					Version: request.Version, RequestID: request.RequestID, Scope: request.Scope,
					Items: []wireResult[routeSelector]{{wireItem: request.Items[0], Result: confirmed, HTTPS: new(true), WebCompatible: new(true)}},
				}
				if test.change != nil {
					test.change(&response)
				}
				body, err := json.Marshal(response)
				if err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				if test.raw != nil {
					body = test.raw(body)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(body)
			})
			client, err := NewRoutes(testInstallation, config, verifierFunc(func(context.Context, access.Actor) error {
				checks.Add(1)
				return nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			result, err := client.CheckRoutes(t.Context(), actor, []service.RouteQuery{testRoute()})
			if !errors.Is(err, errInvalidResponse) || result != nil || checks.Load() != 1 {
				t.Fatalf("inexact reply was accepted, verifier calls %d, error %v", checks.Load(), err)
			}
		})
	}
}

func TestDatabaseMetadataIssuesNoPartialOrUnverifiedResult(t *testing.T) {
	actor := testActor()
	fixture := newTLSFixture(t)
	for _, test := range []struct {
		name       string
		change     func(*wireResponse[databaseSelector])
		firstCheck error
		lastCheck  error
		wantChecks int32
		wantCalls  int32
		want       error
	}{
		{name: "original actor rejected", firstCheck: access.ErrUnauthenticated, wantChecks: 1, want: access.ErrUnauthenticated},
		{name: "original verification unavailable", firstCheck: access.ErrUnavailable, wantChecks: 1, want: access.ErrUnavailable},
		{name: "actor revoked during response", lastCheck: access.ErrUnauthenticated, wantCalls: 1, wantChecks: 2, want: access.ErrUnauthenticated},
		{name: "revalidation unavailable after response", lastCheck: access.ErrUnavailable, wantCalls: 1, wantChecks: 2, want: access.ErrUnavailable},
		{name: "partial proof", wantCalls: 1, wantChecks: 1, want: errInvalidResponse, change: func(p *wireResponse[databaseSelector]) { p.Items = p.Items[:1] }},
		{name: "duplicate proof", wantCalls: 1, wantChecks: 1, want: errInvalidResponse, change: func(p *wireResponse[databaseSelector]) { p.Items[1] = p.Items[0] }},
		{name: "wrong source", wantCalls: 1, wantChecks: 1, want: errInvalidResponse, change: func(p *wireResponse[databaseSelector]) { p.Items[1].Selector.SourceID = "other" }},
		{name: "wrong version", wantCalls: 1, wantChecks: 1, want: errInvalidResponse, change: func(p *wireResponse[databaseSelector]) { p.Items[1].Selector.Version = "other" }},
		{name: "wrong binding key", wantCalls: 1, wantChecks: 1, want: errInvalidResponse, change: func(p *wireResponse[databaseSelector]) { p.Items[1].Selector.Key = "other" }},
		{name: "wrong variable", wantCalls: 1, wantChecks: 1, want: errInvalidResponse, change: func(p *wireResponse[databaseSelector]) { p.Items[1].Selector.EnvName = "OTHER" }},
		{name: "wrong kind", wantCalls: 1, wantChecks: 1, want: errInvalidResponse, change: func(p *wireResponse[databaseSelector]) { p.Items[1].Selector.Kind = "secret" }},
		{name: "route metadata on database", wantCalls: 1, wantChecks: 1, want: errInvalidResponse, change: func(p *wireResponse[databaseSelector]) { p.Items[1].HTTPS = new(false) }},
		{name: "owner unavailable", wantCalls: 1, wantChecks: 1, want: access.ErrUnavailable, change: func(p *wireResponse[databaseSelector]) { p.Items[1].Result = unavailable }},
		{name: "owner rejects original actor", wantCalls: 1, wantChecks: 1, want: access.ErrUnauthenticated, change: func(p *wireResponse[databaseSelector]) { p.Items[1].Result = actorUnauthenticated }},
	} {
		t.Run(test.name, func(t *testing.T) {
			var checks, calls atomic.Int32
			config := fixture.serve(t, ownerIdentity, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				request, ok := readTestRequest[databaseSelector](t, r, actor, ioriv1.EnvironmentService_ReplaceSpec_FullMethodName)
				if !ok || len(request.Items) != 2 {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				response := wireResponse[databaseSelector]{
					Version: request.Version, RequestID: request.RequestID, Scope: request.Scope,
					Items: []wireResult[databaseSelector]{
						{wireItem: request.Items[0], Result: confirmed}, {wireItem: request.Items[1], Result: confirmed},
					},
				}
				if test.change != nil {
					test.change(&response)
				}
				writeTestResponse(w, response)
			})
			client, err := NewDatabases(testInstallation, config, verifierFunc(func(context.Context, access.Actor) error {
				if checks.Add(1) == 1 {
					return test.firstCheck
				}
				return test.lastCheck
			}))
			if err != nil {
				t.Fatal(err)
			}
			if result, err := client.CheckBindings(t.Context(), actor, testBindings()); result != nil || !errors.Is(err, test.want) ||
				calls.Load() != test.wantCalls || checks.Load() != test.wantChecks {
				t.Fatalf("returned a partial or unverified decision, owner calls %d, verification calls %d, error %v", calls.Load(), checks.Load(), err)
			}
		})
	}
}

func TestDatabaseMetadataChecksMaximumBatchInOneExchange(t *testing.T) {
	const count = 1024
	const rpc = ioriv1.EnvironmentService_ReplaceSpec_FullMethodName
	actor := testActor()
	queries := make([]service.BindingQuery, count+1)
	for i := range queries {
		suffix := fmt.Sprintf("%04d", i)
		queries[i] = service.BindingQuery{
			Address: testAddress, RPC: rpc, Kind: "database",
			ComponentID: strings.Repeat("c", 61) + fmt.Sprintf("%02d", i/32),
			EnvName:     strings.Repeat("E", 62) + fmt.Sprintf("%02d", i%32),
			SourceID:    strings.Repeat("s", 124) + suffix,
			Version:     strings.Repeat("v", 124) + suffix,
			Key:         strings.Repeat("k", 124) + suffix,
		}
	}
	var checks, calls atomic.Int32
	config := newTLSFixture(t).serve(t, ownerIdentity, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		request, ok := readTestRequest[databaseSelector](t, r, actor, rpc)
		if !ok || r.URL.Path != DatabasePath || len(request.Items) != count || checks.Load() != 1 || r.ContentLength <= 512<<10 {
			t.Error("owner did not receive one complete database batch following revalidation")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reversed := make([]wireResult[databaseSelector], count)
		for i, item := range request.Items {
			query := queries[i]
			if item.Selector != (databaseSelector{query.ComponentID, query.Kind, query.EnvName, query.SourceID, query.Version, query.Key}) {
				t.Errorf("incorrect selector for binding %d", i)
			}
			outcome := confirmed
			if i%3 == 0 {
				outcome = missingOrMismatch
			}
			reversed[count-1-i] = wireResult[databaseSelector]{wireItem: item, Result: outcome}
		}
		writeTestResponse(w, wireResponse[databaseSelector]{
			Version: request.Version, RequestID: request.RequestID, Scope: request.Scope, Items: reversed,
		})
	})
	client, err := NewDatabases(testInstallation, config, verifierFunc(func(_ context.Context, got access.Actor) error {
		checks.Add(1)
		if got != actor {
			t.Error("revalidation received a different actor")
		}
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	results, err := client.CheckBindings(t.Context(), actor, queries[:count])
	if err != nil || len(results) != count || calls.Load() != 1 || checks.Load() != 2 {
		t.Fatalf("binding batch size %d, owner calls %d, verification calls %d, error %v", len(results), calls.Load(), checks.Load(), err)
	}
	for i, result := range results {
		if want := (service.BindingResult{Query: queries[i], Available: i%3 != 0}); result != want {
			t.Errorf("binding %d did not retain its exact decision", i)
		}
	}
	if results, err := client.CheckBindings(t.Context(), actor, queries); results != nil || !errors.Is(err, access.ErrUnavailable) ||
		calls.Load() != 1 || checks.Load() != 2 {
		t.Fatalf("oversized batch reached the owner or revalidation, owner calls %d, verification calls %d, error %v", calls.Load(), checks.Load(), err)
	}
}

func TestReferenceMetadataRejectsUntrustedQueriesAndOwner(t *testing.T) {
	fixture := newTLSFixture(t)
	var checks, calls atomic.Int32
	verifier := verifierFunc(func(context.Context, access.Actor) error {
		checks.Add(1)
		return nil
	})
	config := fixture.serve(t, ownerIdentity+"-other", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	})
	databases, err := NewDatabases(testInstallation, config, verifier)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func([]service.BindingQuery){
		"cross environment":  func(q []service.BindingQuery) { q[1].Address.EnvironmentID = "ien-1123456789abcdefg" },
		"mixed RPCs":         func(q []service.BindingQuery) { q[1].RPC = ioriv1.EnvironmentService_ValidateSpec_FullMethodName },
		"secret":             func(q []service.BindingQuery) { q[0].Kind = "secret" },
		"config":             func(q []service.BindingQuery) { q[0].Kind = "config" },
		"duplicate selector": func(q []service.BindingQuery) { q[1] = q[0] },
		"value in selector":  func(q []service.BindingQuery) { q[0].Key = "postgres://credential" },
	} {
		t.Run(name, func(t *testing.T) {
			queries := testBindings()
			change(queries)
			if results, err := databases.CheckBindings(t.Context(), testActor(), queries); results != nil || !errors.Is(err, access.ErrUnavailable) {
				t.Fatalf("invalid binding query was not held closed: %v", err)
			}
		})
	}
	routes, err := NewRoutes(testInstallation, config, verifier)
	if err != nil {
		t.Fatal(err)
	}
	actor := testActor()
	actor.ExpiresAt = actor.ExpiresAt.Add(-2 * time.Hour)
	if results, err := routes.CheckRoutes(t.Context(), actor, []service.RouteQuery{testRoute()}); results != nil || !errors.Is(err, access.ErrUnauthenticated) {
		t.Fatalf("expired actor was not rejected: %v", err)
	}
	if results, err := routes.CheckRoutes(t.Context(), testActor(), []service.RouteQuery{testRoute()}); results != nil || !errors.Is(err, access.ErrUnavailable) {
		t.Fatalf("different owner SPIFFE URI was accepted: %v", err)
	}
	if calls.Load() != 0 || checks.Load() != 1 {
		t.Fatalf("owner received an untrusted request (%d), verifier called %d times", calls.Load(), checks.Load())
	}
	config.Path = RoutePath
	if _, err := NewDatabases(testInstallation, config, verifier); !errors.Is(err, errInvalidConfig) {
		t.Fatalf("database client accepted the route owner's path: %v", err)
	}
}

func testActor() access.Actor {
	return access.Actor{
		SubjectID: "service_account:worker-1", ClientID: "sa-key-1", AccountID: "account-1", Level: 0,
		ExpiresAt: time.Now().Add(time.Hour).UTC().Truncate(time.Second),
	}
}

func testRoute() service.RouteQuery {
	return service.RouteQuery{Address: testAddress, RPC: ioriv1.EnvironmentService_ValidateSpec_FullMethodName, ComponentID: "web", RouteID: "route-1", RouteVersion: "r2"}
}

func testBindings() []service.BindingQuery {
	return []service.BindingQuery{
		{Address: testAddress, RPC: ioriv1.EnvironmentService_ReplaceSpec_FullMethodName, ComponentID: "web", Kind: "database", EnvName: "DATABASE_URL", SourceID: "db-1", Version: "v1", Key: "dsn"},
		{Address: testAddress, RPC: ioriv1.EnvironmentService_ReplaceSpec_FullMethodName, ComponentID: "web", Kind: "database", EnvName: "DATABASE_PORT", SourceID: "db-1", Version: "v2", Key: "port"},
	}
}

func readTestRequest[S selector](t *testing.T, r *http.Request, actor access.Actor, rpc string) (wireRequest[S], bool) {
	t.Helper()
	var request wireRequest[S]
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" ||
		r.TLS == nil || len(r.TLS.PeerCertificates) != 1 || len(r.TLS.VerifiedChains) == 0 ||
		len(r.TLS.PeerCertificates[0].URIs) != 1 || r.TLS.PeerCertificates[0].URIs[0].String() != ioriIdentity ||
		decoder.Decode(&request) != nil {
		t.Error("owner did not receive a strict metadata request from the Iori certificate")
		return request, false
	}
	id, err := uuid.Parse(request.RequestID)
	if err != nil || id.Version() != 4 || request.Version != 1 || request.Scope.RPC != rpc ||
		request.Scope.InstallationID != testInstallation || request.Scope.Address != wireAddress(testAddress) ||
		request.Scope.Actor != (wireActor{actor.SubjectID, actor.ClientID, actor.AccountID, actor.Level, actor.ExpiresAt.Format(time.RFC3339)}) {
		t.Error("owner did not receive the exact asserted identity, RPC and target")
		return request, false
	}
	return request, true
}

func writeTestResponse[S selector](w http.ResponseWriter, response wireResponse[S]) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

type tlsFixture struct {
	issuer *x509.Certificate
	signer ed25519.PrivateKey
	roots  *x509.CertPool
}

func newTLSFixture(t *testing.T) tlsFixture {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().Add(-time.Hour)
	ca := &x509.Certificate{NotBefore: start, NotAfter: start.Add(2 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, ca, ca, public, private)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(issuer)
	return tlsFixture{issuer: issuer, signer: private, roots: roots}
}

func (f tlsFixture) leaf(t *testing.T, usage x509.ExtKeyUsage, uri string) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		NotBefore: f.issuer.NotBefore, NotAfter: f.issuer.NotAfter, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		KeyUsage: x509.KeyUsageDigitalSignature, URIs: []*url.URL{id}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	raw, err := x509.CreateCertificate(rand.Reader, cert, f.issuer, public, f.signer)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: private}
}

func (f tlsFixture) serve(t *testing.T, peer string, handler http.HandlerFunc) ownerhttp.Config {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{f.leaf(t, x509.ExtKeyUsageServerAuth, peer)},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: f.roots,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return ownerhttp.Config{Origin: server.URL, PeerURI: ownerIdentity, RootCAs: f.roots,
		ClientCertificate: f.leaf(t, x509.ExtKeyUsageClientAuth, ioriIdentity)}
}
