// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type carrierToolFixture struct {
	data             map[string]string
	publishErr       error
	verifyErr        error
	copies, verifies int
}

func (t *carrierToolFixture) copyAndSign(context.Context, subject) (map[string]string, error) {
	t.copies++
	return maps.Clone(t.data), t.publishErr
}

func (t *carrierToolFixture) matchesReceipt(expected subject, data map[string]string) bool {
	return len(data) == 4 && data[imageField] == expected.image &&
		data[publicKeyField] == t.data[publicKeyField] && data[keyDigestField] == t.data[keyDigestField] &&
		(data[bundleField] == "original bundle" || data[bundleField] == "concurrent bundle")
}

func (t *carrierToolFixture) verifyPublished(context.Context, subject, []byte) error {
	t.verifies++
	return t.verifyErr
}

func TestCarrierReconcileSealsOnlyAfterPublishingAndRechecksLiveZot(t *testing.T) {
	for _, scenario := range []struct {
		name                       string
		failCopy, failReadback     bool
		preseal, prefill, foreign  bool
		lostResponse, winner       bool
		newUID                     bool
		wantError                  bool
		copies, verifications, cas int
	}{
		{name: "initial publication", copies: 1, cas: 1},
		{name: "failed Zot publish does not seal", failCopy: true, wantError: true, copies: 1},
		{name: "sealed restart checks live registry", preseal: true, verifications: 1},
		{name: "Zot outage keeps receipt sealed and fails readiness", preseal: true, failReadback: true, wantError: true, verifications: 1},
		{name: "occupied reservation", prefill: true, wantError: true},
		{name: "another signer", preseal: true, foreign: true, wantError: true},
		{name: "acknowledgement lost after write", lostResponse: true, copies: 1, cas: 1},
		{name: "concurrent valid seal", winner: true, copies: 1, verifications: 1, cas: 1},
		{name: "replaced receipt", newUID: true, copies: 1, cas: 1, wantError: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			expected := carrierSubject("sha256:" + strings.Repeat("a", 64))
			tools := &carrierToolFixture{data: map[string]string{
				imageField: expected.image, publicKeyField: "signer", keyDigestField: "key digest", bundleField: "original bundle",
			}}
			current := destinationMap{APIVersion: "v1", Kind: "ConfigMap", Metadata: destinationMeta{
				Name: publicationName, Namespace: namespace, UID: "11111111-1111-4111-8111-111111111111", ResourceVersion: "42",
				Labels:      map[string]string{"app.kubernetes.io/managed-by": "Helm"},
				Annotations: map[string]string{"meta.helm.sh/release-name": "zot", "meta.helm.sh/release-namespace": namespace},
			}}
			current.Immutable = scenario.preseal
			if scenario.preseal || scenario.prefill {
				current.Data = maps.Clone(tools.data)
			}
			if scenario.foreign {
				current.Data[publicKeyField] = "another signer"
			}
			if scenario.failCopy {
				tools.publishErr = errors.New("copy failed")
			}
			if scenario.failReadback {
				tools.verifyErr = errors.New("live registry unavailable")
			}
			var mu sync.Mutex
			patches := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if r.URL.RequestURI() != kubernetesPath || r.Header.Get("Authorization") != "Bearer fixture" {
					t.Error("unexpected carrier receipt request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodPatch {
					var proposed destinationMap
					if r.Header.Get("Content-Type") != "application/merge-patch+json" ||
						json.NewDecoder(r.Body).Decode(&proposed) != nil || !proposed.Immutable || current.Immutable ||
						proposed.Metadata.UID != current.Metadata.UID || proposed.Metadata.ResourceVersion != current.Metadata.ResourceVersion {
						t.Error("invalid carrier receipt preconditions")
						w.WriteHeader(http.StatusConflict)
						return
					}
					patches++
					current.Data = proposed.Data
					current.Immutable = true
					current.Metadata.ResourceVersion = "43"
					if scenario.newUID {
						current.Metadata.UID = "22222222-2222-4222-8222-222222222222"
					}
					if scenario.winner {
						current.Data[bundleField] = "concurrent bundle"
						w.WriteHeader(http.StatusConflict)
						return
					}
					if scenario.lostResponse {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
				} else if r.Method != http.MethodGet {
					t.Errorf("unexpected method %s", r.Method)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(current)
			}))
			defer server.Close()
			target := &destination{client: server.Client(), origin: server.URL, token: "fixture"}
			reservation, err := target.read(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			err = reconcileCarrierReceipt(t.Context(), target, reservation, expected, tools)
			if (err != nil) != scenario.wantError {
				t.Fatalf("reconcile returned %v, want an error: %t", err, scenario.wantError)
			}
			mu.Lock()
			defer mu.Unlock()
			if tools.copies != scenario.copies || tools.verifies != scenario.verifications || patches != scenario.cas {
				t.Fatalf("unexpected copies=%d, verifications=%d, receipt patches=%d", tools.copies, tools.verifies, patches)
			}
		})
	}
}
