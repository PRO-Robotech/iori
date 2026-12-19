// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const trustManagerTestTarget = "/api/v1/namespaces/prt-trust-manager/configmaps/openbao-trust-source"

func TestPublishTrustManagerPKISealsFirstPublicationAndResumes(t *testing.T) {
	f, api := newTrustManagerFixture(t)
	f.mu.Lock()
	f.loseReply = true
	f.mu.Unlock()
	for range 2 {
		if err := api.publishTrustManagerPKI(t.Context(), f.anchors, unifiedKindPKIProfile); err != nil {
			t.Fatal(err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	want := []string{
		"GET " + trustManagerTestTarget,
		"PATCH " + trustManagerTestTarget,
		"GET " + trustManagerTestTarget,
		"GET " + trustManagerTestTarget,
	}
	if !reflect.DeepEqual(f.requests, want) || !f.target.Immutable || !maps.Equal(f.target.Data, f.anchors) {
		t.Fatal("unexpected trust-manager publication or replay")
	}
	if f.target.Metadata.Annotations["iori.pro-robotech.io/openbao-pki-uid"] != f.target.Metadata.UID ||
		f.target.Metadata.Annotations["iori.pro-robotech.io/openbao-pki-sha256"] != trustManagerFixtureDigest(t, f.anchors) {
		t.Fatal("sealed trust-manager public source does not retain its source UID and digest")
	}
}

func TestPublishTrustManagerPKIRejectsSourceAndTargetDrift(t *testing.T) {
	for _, tc := range []struct {
		name      string
		change    func(*trustManagerFixture)
		mutate    func(*publishedConfigMap)
		errorText string
		writes    int
	}{
		{"invalid source UID", func(f *trustManagerFixture) { f.target.Metadata.UID = "invalid-source" }, nil, "invalid trust-manager source reservation", 0},
		{"missing database binding issuer", func(f *trustManagerFixture) {
			delete(f.anchors, kindD5BindingClientCA+".ca.crt")
		}, nil, "invalid OpenBao d5-binding-client issuer", 0},
		{"unexpected source entry", func(f *trustManagerFixture) {
			f.anchors["other"] = "unexpected data"
		}, nil, "unexpected OpenBao public PKI inventory", 0},
		{"wrong anchor", func(f *trustManagerFixture) {
			f.anchors["kaname-postgres.anchor.crt"] = f.anchors["iori-postgres.anchor.crt"]
		}, nil, "CA public key, identity or lifetime", 0},
		{"wrong release", func(f *trustManagerFixture) {
			f.target.Metadata.Annotations["meta.helm.sh/release-name"] = "openbao"
		}, nil, "unexpected owner or type", 0},
		{"wrong namespace", func(f *trustManagerFixture) {
			f.target.Metadata.Namespace = "prt-openbao"
		}, nil, "unexpected owner or type", 0},
		{"unexpected owner reference", func(f *trustManagerFixture) {
			f.target.Metadata.OwnerReferences = []json.RawMessage{json.RawMessage(`{"name":"other"}`)}
		}, nil, "unexpected owner or type", 0},
		{"binary data on target", func(f *trustManagerFixture) {
			f.target.BinaryData = map[string]string{"unexpected": "Zml4dHVyZQ=="}
		}, nil, "unexpected owner or type", 0},
		{"target not reserved", func(f *trustManagerFixture) {
			f.target.Data = map[string]string{"unexpected": "fixture"}
		}, nil, "different publication", 0},
		{"preexisting source pin", func(f *trustManagerFixture) {
			f.target.Metadata.Annotations[trustManagerPKIUID] = f.target.Metadata.UID
		}, nil, "already has authority annotations", 0},
		{"target replaced after patch", nil, func(cm *publishedConfigMap) {
			cm.Metadata.UID = "834c5fe4-2c46-4dd1-aa2e-79ecdfd4e5a7"
		}, "could not confirm", 1},
		{"unchanged version", nil, func(cm *publishedConfigMap) {
			cm.Metadata.ResourceVersion = "1"
		}, "could not confirm", 1},
		{"digest changed after patch", nil, func(cm *publishedConfigMap) {
			cm.Metadata.Annotations[trustManagerPKIDigest] = strings.Repeat("0", 64)
		}, "could not confirm", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, api := newTrustManagerFixture(t)
			f.mu.Lock()
			if tc.change != nil {
				tc.change(f)
			}
			f.mutate = tc.mutate
			f.mu.Unlock()
			err := api.publishTrustManagerPKI(t.Context(), f.anchors, unifiedKindPKIProfile)
			if err == nil || !strings.Contains(err.Error(), tc.errorText) {
				t.Fatalf("expected %q error, got %v", tc.errorText, err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.writes != tc.writes {
				t.Fatalf("expected %d publication writes, got %d", tc.writes, f.writes)
			}
		})
	}
}

func TestPublishTrustManagerPKIRejectsRestoredPKIWithNewUID(t *testing.T) {
	f, api := newTrustManagerFixture(t)
	if err := api.publishTrustManagerPKI(t.Context(), f.anchors, unifiedKindPKIProfile); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.target.Metadata.UID = "834c5fe4-2c46-4dd1-aa2e-79ecdfd4e5a7"
	f.mu.Unlock()
	if err := api.publishTrustManagerPKI(t.Context(), f.anchors, unifiedKindPKIProfile); err == nil || !strings.Contains(err.Error(), "different publication") {
		t.Fatalf("expected rejection of the replaced source, got %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writes != 1 {
		t.Fatalf("unexpected publication writes: %d", f.writes)
	}
}

type trustManagerFixture struct {
	t         *testing.T
	mu        sync.Mutex
	anchors   map[string]string
	target    publishedConfigMap
	mutate    func(*publishedConfigMap)
	loseReply bool
	requests  []string
	writes    int
}

func newTrustManagerFixture(t *testing.T) (*trustManagerFixture, *kubernetesAPI) {
	t.Helper()
	_, anchors := kindPKIProfileFixture(t, unifiedKindPKIProfile)
	object := func(namespace, name, release, uid string) publishedConfigMap {
		return publishedConfigMap{
			APIVersion: "v1", Kind: "ConfigMap",
			Metadata: configMetadata{
				Namespace: namespace, Name: name, UID: uid, ResourceVersion: "1",
				Labels:      map[string]string{"app.kubernetes.io/managed-by": "Helm"},
				Annotations: map[string]string{"meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": namespace},
			},
		}
	}
	f := &trustManagerFixture{
		t:       t,
		anchors: anchors,
		target:  object("prt-trust-manager", "openbao-trust-source", "trust-manager", "538932ec-20a5-48d1-8de7-d903d6d1a906"),
	}
	server := httptest.NewTLSServer(http.HandlerFunc(f.serveHTTP))
	t.Cleanup(server.Close)
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return f, &kubernetesAPI{client: server.Client(), origin: *origin, token: "fixture"}
}

func (f *trustManagerFixture) serveHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
	if r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer fixture" {
		f.t.Error("unexpected public PKI request identity or query")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == trustManagerTestTarget:
		writeBaoFixtureJSON(w, f.target)
	case r.Method == http.MethodPatch && r.URL.Path == trustManagerTestTarget:
		f.writes++
		var patch publishedConfigMap
		if r.Header.Get("Content-Type") != "application/merge-patch+json" || json.NewDecoder(r.Body).Decode(&patch) != nil ||
			f.target.Immutable || !patch.Immutable || patch.Metadata.UID != f.target.Metadata.UID ||
			patch.Metadata.ResourceVersion != f.target.Metadata.ResourceVersion || len(patch.BinaryData) != 0 ||
			!maps.Equal(patch.Data, f.anchors) || len(patch.Metadata.Annotations) != 2 ||
			patch.Metadata.Annotations["iori.pro-robotech.io/openbao-pki-uid"] != f.target.Metadata.UID ||
			patch.Metadata.Annotations["iori.pro-robotech.io/openbao-pki-sha256"] != trustManagerFixtureDigest(f.t, f.anchors) {
			f.t.Error("expected UID and resourceVersion, the exact public PKI and its source pins")
			w.WriteHeader(http.StatusConflict)
			return
		}
		maps.Copy(f.target.Metadata.Annotations, patch.Metadata.Annotations)
		f.target.Immutable, f.target.Data, f.target.Metadata.ResourceVersion = true, patch.Data, "2"
		if f.mutate != nil {
			f.mutate(&f.target)
		}
		if f.loseReply {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		writeBaoFixtureJSON(w, f.target)
	default:
		f.t.Error("unexpected access outside the sole public PKI source")
		w.WriteHeader(http.StatusForbidden)
	}
}

func trustManagerFixtureDigest(t *testing.T, data map[string]string) string {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return digest(raw)
}
