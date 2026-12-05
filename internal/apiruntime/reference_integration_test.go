// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	refAvailable = iota
	refRouteDenied
	refDatabaseDenied
	refWrongScope
	refActorRevoked
	refMaxRoutes
	refRouteUnavailable
	refLateKanameUnavailable
	refRouteAtAttemptDeadline
)

const runtimeReferenceDeclaration = `{"schemaVersion":"1","components":[{"componentId":"web","kind":"web",` +
	`"image":"registry.example/catalog@sha256:1111111111111111111111111111111111111111111111111111111111111111",` +
	`"containerPort":8080,"readinessProbe":{"path":"/healthz","port":8080},` +
	`"route":{"id":"runtime-route","version":"route-v1"},` +
	`"bindings":[{"kind":"database","envName":"APP_DATABASE","ref":{"id":"runtime-db","version":"db-v1"},"key":"DATABASE_URL"}]}]}`

type runtimeReferences struct {
	owners        *ReferenceOwners
	fault         atomic.Int32
	routeCalls    atomic.Int32
	databaseCalls atomic.Int32
	publicRevoked *atomic.Bool
	publicOffline *atomic.Bool
	replace       atomic.Bool
}

func newRuntimeReferences(t *testing.T, publicRevoked *atomic.Bool) *runtimeReferences {
	t.Helper()
	f := &runtimeReferences{publicRevoked: publicRevoked}
	client := newRuntimeCert(t, x509.ExtKeyUsageClientAuth, "spiffe://runtime.test/reference-reader")
	makeOwner := func(path, peer string, selector map[string]string, route bool) ownerhttp.Config {
		t.Helper()
		certificate := newRuntimeCert(t, x509.ExtKeyUsageServerAuth, peer)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			f.ownerReply(t, w, r, path, selector, route)
		}))
		server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12,
			ClientCAs: runtimeRoots(client), ClientAuth: tls.RequireAndVerifyClientCert}
		server.StartTLS()
		t.Cleanup(server.Close)
		return ownerhttp.Config{Origin: server.URL, PeerURI: peer, ClientCertificate: client,
			RootCAs: runtimeRoots(certificate), Timeout: time.Second}
	}
	f.owners = &ReferenceOwners{
		InstallationID: "runtime",
		Routes: makeOwner(referencemeta.RoutePath, "spiffe://runtime.test/route-owner",
			map[string]string{"componentId": "web", "routeId": "runtime-route", "routeVersion": "route-v1"}, true),
		Databases: makeOwner(referencemeta.DatabasePath, "spiffe://runtime.test/database-owner",
			map[string]string{"componentId": "web", "kind": "database", "envName": "APP_DATABASE",
				"sourceId": "runtime-db", "version": "db-v1", "key": "DATABASE_URL"}, false),
	}
	return f
}

func (f *runtimeReferences) ownerReply(t *testing.T, w http.ResponseWriter, r *http.Request, path string, wantSelector map[string]string, route bool) {
	t.Helper()
	if route {
		f.routeCalls.Add(1)
	} else {
		f.databaseCalls.Add(1)
	}
	var packet struct {
		Version   int    `json:"version"`
		RequestID string `json:"requestId"`
		Scope     struct {
			InstallationID string            `json:"installationId"`
			Address        map[string]string `json:"address"`
			RPC            string            `json:"rpc"`
			Actor          struct {
				SubjectID string `json:"subjectId"`
				ClientID  string `json:"clientId"`
				AccountID string `json:"accountId"`
				ACRLevel  int    `json:"acrLevel"`
				ExpiresAt string `json:"expiresAt"`
			} `json:"actor"`
		} `json:"scope"`
		Items []struct {
			ID       string            `json:"itemId"`
			Selector map[string]string `json:"selector"`
		} `json:"items"`
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	const callerURI = "spiffe://runtime.test/reference-reader"
	mode := f.fault.Load()
	wantCount, wantRPC := 1, ioriv1.EnvironmentService_ValidateSpec_FullMethodName
	if mode == refMaxRoutes && route {
		wantCount = 32
	}
	if f.replace.Load() {
		wantRPC = ioriv1.EnvironmentService_ReplaceSpec_FullMethodName
	}
	if r.Method != http.MethodPost || r.URL.RequestURI() != path || r.Header.Get("Authorization") != "" ||
		r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates[0].URIs) != 1 ||
		r.TLS.PeerCertificates[0].URIs[0].String() != callerURI || decoder.Decode(&packet) != nil ||
		packet.Version != 1 || packet.RequestID == "" || packet.Scope.InstallationID != "runtime" || len(packet.Items) != wantCount ||
		packet.Scope.RPC != wantRPC || packet.Scope.Actor.SubjectID != "service_account:runtime-caller" ||
		packet.Scope.Actor.ClientID != "runtime-key" || packet.Scope.Actor.AccountID != runtimeAccount || packet.Scope.Actor.ACRLevel != 0 ||
		packet.Scope.Actor.ExpiresAt == "" ||
		len(packet.Scope.Address) != 4 || packet.Scope.Address["accountId"] != runtimeAccount || packet.Scope.Address["projectId"] != runtimeProject ||
		packet.Scope.Address["applicationId"] != runtimeApp || packet.Scope.Address["environmentId"] != runtimeEnv {
		t.Error("reference owner received a request outside the expected original actor, mTLS and environment scope")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if route && mode == refRouteUnavailable {
		http.Error(w, "synthetic-owner-outage", http.StatusServiceUnavailable)
		return
	}
	if route && mode == refRouteAtAttemptDeadline {
		<-r.Context().Done()
		return
	}
	results := make([]map[string]any, 0, len(packet.Items))
	for i, item := range packet.Items {
		expected := wantSelector
		if wantCount == 32 {
			expected = map[string]string{"componentId": fmt.Sprintf("web-%02d", i), "routeId": fmt.Sprintf("runtime-route-%02d", i), "routeVersion": "route-v1"}
		}
		if item.ID == "" || !maps.Equal(item.Selector, expected) {
			t.Error("reference owner received the wrong immutable selector")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		result := map[string]any{"itemId": item.ID, "selector": item.Selector, "result": "confirmed"}
		if (route && mode == refRouteDenied) || (!route && mode == refDatabaseDenied) {
			result["result"] = "missing_or_mismatch"
		} else if route {
			result["https"], result["webCompatible"] = true, true
		}
		results = append(results, result)
	}
	if !route && mode == refWrongScope {
		packet.Scope.Address["environmentId"] = "ien-00000000000000002"
	} else if !route && mode == refActorRevoked {
		f.publicRevoked.Store(true)
	} else if !route && mode == refLateKanameUnavailable {
		f.publicOffline.Store(true)
	}
	if mode == refMaxRoutes && route {
		// 32 serial round trips at this latency exceed the public API budget.
		time.Sleep(125 * time.Millisecond)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"version": 1, "scope": packet.Scope, "requestId": packet.RequestID, "items": results,
	})
}

func (f *runtimeReferences) requireValidation(t *testing.T, public *http.Client, environmentPath, token string) {
	for _, test := range []struct {
		name    string
		mode    int32
		code    int
		outcome string
		dbCalls int32
	}{
		{"available", refAvailable, http.StatusOK, `"valid":true`, 1},
		{"route_denied", refRouteDenied, http.StatusBadRequest, "REFERENCE_UNAVAILABLE_TO_TARGET", 0},
		{"database_denied", refDatabaseDenied, http.StatusBadRequest, "REFERENCE_UNAVAILABLE_TO_TARGET", 1},
		{"forged_scope", refWrongScope, http.StatusServiceUnavailable, "DEPENDENCY_UNAVAILABLE", 1},
		{"route_outage", refRouteUnavailable, http.StatusServiceUnavailable, "DEPENDENCY_UNAVAILABLE", 0},
		{"late_actor_revocation", refActorRevoked, http.StatusUnauthorized, "AUTHN_REQUIRED", 1},
		{"late_kaname_outage", refLateKanameUnavailable, http.StatusServiceUnavailable, "DEPENDENCY_UNAVAILABLE", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			f.publicRevoked.Store(false)
			f.publicOffline.Store(false)
			f.fault.Store(test.mode)
			previousRoute, previousDatabase := f.routeCalls.Load(), f.databaseCalls.Load()
			code, body := runtimeRefRequest(t, public, http.MethodPost, environmentPath+":validateSpec", token, "", runtimeReferenceDeclaration)
			if code != test.code || !strings.Contains(string(body), test.outcome) ||
				f.routeCalls.Load() != previousRoute+1 || f.databaseCalls.Load() != previousDatabase+test.dbCalls {
				t.Fatalf("metadata validation HTTP %d, want %d (%s)", code, test.code, body)
			}
			if bytes.Contains(body, []byte("synthetic-owner-outage")) || bytes.Contains(body, []byte("route_resolver")) ||
				bytes.Contains(body, []byte("database_resolver")) {
				t.Fatal("metadata response exposed an operator diagnosis")
			}
		})
	}
	f.publicRevoked.Store(false)
	f.publicOffline.Store(false)
}

func (f *runtimeReferences) requireMaxRoutes(t *testing.T, public *http.Client, environmentPath, token string) {
	t.Helper()
	var components []string
	for i := range 32 {
		components = append(components, fmt.Sprintf(`{"componentId":"web-%02d","kind":"web",`+
			`"image":"registry.example/catalog@sha256:1111111111111111111111111111111111111111111111111111111111111111",`+
			`"containerPort":8080,"readinessProbe":{"path":"/healthz","port":8080},`+
			`"route":{"id":"runtime-route-%02d","version":"route-v1"}}`, i, i))
	}
	declaration := `{"schemaVersion":"1","components":[` + strings.Join(components, ",") + `]}`
	previousRoute, previousDatabase := f.routeCalls.Load(), f.databaseCalls.Load()
	f.fault.Store(refMaxRoutes)
	code, body := runtimeRefRequest(t, public, http.MethodPost, environmentPath+":validateSpec", token, "", declaration)
	if code != http.StatusOK || !bytes.Contains(body, []byte(`"valid":true`)) ||
		f.routeCalls.Load() != previousRoute+1 || f.databaseCalls.Load() != previousDatabase {
		t.Fatalf("32 routes were not validated in one owner packet, HTTP %d (%s)", code, body)
	}
}

func (f *runtimeReferences) requireReplaceAndReplay(t *testing.T, public *http.Client, environmentPath, token string) {
	t.Helper()
	code, before := runtimeRefRequest(t, public, http.MethodGet, environmentPath, token, "", "")
	var current struct {
		Precondition string `json:"writePrecondition"`
	}
	if code != http.StatusOK || json.Unmarshal(before, &current) != nil || current.Precondition == "" {
		t.Fatalf("deployment base unavailable, HTTP %d (%s)", code, before)
	}
	const key = "runtime-d5-exact-replace"
	declaration := fmt.Sprintf(`{"writePrecondition":%q,"spec":%s}`, current.Precondition, runtimeReferenceDeclaration)
	f.replace.Store(true)
	defer f.replace.Store(false)
	f.fault.Store(refAvailable)
	previousRoute, previousDatabase := f.routeCalls.Load(), f.databaseCalls.Load()
	code, receipt := runtimeRefRequest(t, public, http.MethodPost, environmentPath+":replaceSpec", token, key, declaration)
	if code != http.StatusOK || !bytes.Contains(receipt, []byte(`"result":"saved"`)) ||
		f.routeCalls.Load() != previousRoute+1 || f.databaseCalls.Load() != previousDatabase+1 {
		t.Fatalf("ReplaceSpec did not write after the exact metadata checks, HTTP %d (%s)", code, receipt)
	}
	f.fault.Store(refRouteDenied)
	code, replay := runtimeRefRequest(t, public, http.MethodPost, environmentPath+":replaceSpec", token, key, declaration)
	if code != http.StatusOK || !bytes.Equal(receipt, replay) ||
		f.routeCalls.Load() != previousRoute+1 || f.databaseCalls.Load() != previousDatabase+1 {
		t.Fatalf("exact ReplaceSpec replay crossed the owner boundary, HTTP %d (%s)", code, replay)
	}
}

func runtimeRefRequest(t *testing.T, public *http.Client, method, endpoint, token, key, payload string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, endpoint, strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if payload != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	resp, err := public.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, body
}
