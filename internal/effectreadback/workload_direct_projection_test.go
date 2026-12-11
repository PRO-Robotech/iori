// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestDirectWorkloadProjectionReaderBindsRequestAndClassifiesReadback(t *testing.T) {
	const installation = "test-installation"
	query, target := workloadPlanTestQuery(t)
	scope, err := newWireScope(installation, query.Scope)
	if err != nil {
		t.Fatal(err)
	}
	const normalizedOrigin = "https://vault.example"
	endpoint := vaultkv.Endpoint{Origin: normalizedOrigin + ":443/", Namespace: "production", KVMount: "iori", AuthMode: vaultkv.AuthKanameJWT}
	input := profileOwnerTestPlan(query.ProfileID)
	input.VaultAuthMount, input.VaultRole = "", ""
	input.DirectDelivery = &DirectDeliveryPlan{
		ConfigMap: "approved-delivery", MaterialDigest: payloadTestApply, SubjectTokenAudience: "urn:kaname:exchange",
	}
	input.Bindings = append(input.Bindings, bindingData{Kind: "secret", ID: "ise-00000000000000001", Version: "2", Slot: "SECRET"})
	input.Render = append(input.Render, WorkloadRenderBinding{Slot: "SECRET", EnvName: "SECRET", VaultDataPath: "iori/data/secret/2",
		VaultKVVersion: 1, Key: "secret", FileName: "secret.json"})
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := decodeWorkloadPlan(testWorkloadProfileValue(time.Now(), raw), query, target)
	if err != nil {
		t.Fatal(err)
	}

	// Both sets reach the owner sorted by slot, with the pinned database version
	// from the sealed plan as a JSON string. Keep the input plan in original order.
	slices.Reverse(input.Bindings)
	slices.Reverse(input.Render)
	wantPlan, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	ca := newTransportTestCA(t)
	for _, test := range []struct {
		name       string
		edit       func(*directProjectionResponse)
		status     int
		brokenBody bool
		tls12Only  bool
		mixedPlan  bool
		emptyPlan  bool
		wantMatch  bool
		wantError  error
		wantCalls  int32
	}{
		{name: "confirmed", wantMatch: true, wantCalls: 1},
		{name: "confirmed empty plan", emptyPlan: true, wantMatch: true, wantCalls: 1},
		{name: "empty plan with excess permissions", emptyPlan: true, wantCalls: 1, edit: func(r *directProjectionResponse) {
			r.Result = statusevidence.MissingOrMismatch
		}},
		{name: "empty plan with stale measurement", emptyPlan: true, wantError: errOwnerUnavailable, wantCalls: 1, edit: func(r *directProjectionResponse) {
			r.MeasuredAt.Time = r.MeasuredAt.Add(-time.Minute)
		}},
		{name: "revoked", wantCalls: 1, edit: func(r *directProjectionResponse) { r.Result = statusevidence.MissingOrMismatch }},
		{name: "unavailable", wantError: errOwnerUnavailable, wantCalls: 1, edit: func(r *directProjectionResponse) { r.Result = statusevidence.Unavailable }},
		{name: "unknown decision", wantError: errOwnerUnavailable, wantCalls: 1, edit: func(r *directProjectionResponse) { r.Result = "pending" }},
		{name: "malformed response", wantError: errOwnerUnavailable, wantCalls: 1, brokenBody: true},
		{name: "stale measurement", wantError: errOwnerUnavailable, wantCalls: 1, edit: func(r *directProjectionResponse) {
			r.MeasuredAt.Time = r.MeasuredAt.Add(-time.Minute)
		}},
		{name: "read before measurement", wantError: errOwnerUnavailable, wantCalls: 1, edit: func(r *directProjectionResponse) {
			r.ReadAt.Time = r.MeasuredAt.Add(-time.Second)
		}},
		{name: "future response", wantError: errOwnerUnavailable, wantCalls: 1, edit: func(r *directProjectionResponse) {
			r.ReadAt.Time = r.MeasuredAt.Add(time.Minute)
		}},
		{name: "wrong nonce", wantError: errOwnerUnavailable, wantCalls: 1, edit: func(r *directProjectionResponse) {
			r.RequestID = "11111111-1111-4111-8111-111111111111"
		}},
		{name: "wrong digest", wantError: errOwnerUnavailable, wantCalls: 1, edit: func(r *directProjectionResponse) {
			r.RequestDigest = payloadTestRuntime
		}},
		{name: "HTTP 404 is unavailable", wantError: errOwnerUnavailable, wantCalls: 1, status: http.StatusNotFound,
			edit: func(r *directProjectionResponse) { r.Result = statusevidence.MissingOrMismatch }},
		{name: "mixed plan rejected before request", wantError: errMalformedEvidence, mixedPlan: true},
		{name: "TLS 1.2 rejected before request", wantError: errOwnerUnavailable, tls12Only: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			requestPlan, expectedPlan := *plan, wantPlan
			if test.emptyPlan {
				requestPlan.Bindings, requestPlan.Render = []statusevidence.Binding{}, []WorkloadRenderBinding{}
				emptyInput := input
				emptyInput.Bindings, emptyInput.Render = []bindingData{}, []WorkloadRenderBinding{}
				var err error
				expectedPlan, err = json.Marshal(emptyInput)
				if err != nil {
					t.Fatal(err)
				}
			}
			var calls atomic.Int32
			handle := func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				body, err := io.ReadAll(req.Body)
				var request directProjectionRequest
				if err != nil || req.Method != http.MethodPost || req.URL.RequestURI() != "/v1/read-back-workload-projection" ||
					req.Header.Get("Cache-Control") != "no-store" || req.Header.Get("Content-Type") != "application/json" ||
					len(req.Header.Values("Authorization")) != 0 || len(req.Header.Values("X-Vault-Token")) != 0 || req.TLS == nil ||
					req.TLS.Version != tls.VersionTLS13 || len(req.TLS.VerifiedChains) == 0 || len(req.TLS.PeerCertificates) == 0 ||
					!ownerhttp.MatchesPeerURI(req.TLS.PeerCertificates[0], "spiffe://d6.test/reader/iori") ||
					decodeObject(body, &request) != nil || request.Version != 1 || !jwsv1.ValidJTI(request.RequestID) ||
					request.Scope != scope || request.Target != target || request.ComponentID != query.ComponentID ||
					request.Vault != (directProjectionEndpoint{Origin: normalizedOrigin, Namespace: endpoint.Namespace, KVMount: endpoint.KVMount}) ||
					!bytes.Equal(request.Plan, expectedPlan) {
					t.Error("incorrect projection request or transport")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				now := time.Now()
				response := directProjectionResponse{
					Version: 1, RequestID: request.RequestID, RequestDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(body)),
					Result: statusevidence.Confirmed, MeasuredAt: timestamp{now}, ReadAt: timestamp{now},
				}
				if test.edit != nil {
					test.edit(&response)
				}
				w.Header().Set("Content-Type", "application/json")
				if test.status != 0 {
					w.WriteHeader(test.status)
				}
				if test.brokenBody {
					_, _ = io.WriteString(w, `{"version":`)
					return
				}
				if err := json.NewEncoder(w).Encode(response); err != nil {
					t.Error(err)
				}
			}
			owner := ownerConfigForTest(t, ca, "direct-projection", handle)
			if test.tls12Only {
				owner.Origin = startTransportTestOwner(t, &tls.Config{
					Certificates: []tls.Certificate{ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1", owner.PeerURI)},
					ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: ca.pool, MaxVersion: tls.VersionTLS12,
				}, handle)
			}
			reader, err := NewDirectWorkloadProjectionReader(DirectWorkloadProjectionConfig{
				InstallationID: installation, ClusterID: input.ClusterID, Target: target, Endpoint: endpoint,
				Owner: ownerhttp.Config{Origin: owner.Origin, PeerURI: owner.PeerURI, RootCAs: owner.RootCAs,
					ClientCertificate: owner.ClientCertificate, Timeout: time.Second},
			})
			if err != nil {
				t.Fatal(err)
			}
			if test.mixedPlan {
				requestPlan.VaultAuthMount, requestPlan.VaultRole = "auth/kubernetes", "legacy-role"
			}
			matches, err := reader.Verify(t.Context(), &requestPlan)
			if matches != test.wantMatch || !errors.Is(err, test.wantError) || calls.Load() != test.wantCalls {
				t.Fatalf("matches=%v error=%v calls=%d, want matches=%v error=%v calls=%d",
					matches, err, calls.Load(), test.wantMatch, test.wantError, test.wantCalls)
			}
		})
	}
}
