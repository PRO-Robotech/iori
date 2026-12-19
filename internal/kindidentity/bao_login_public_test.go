// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
)

func TestPublishPlatformLogin(t *testing.T) {
	_, anchors := kindPKIProfileFixture(t, unifiedKindPKIProfile)
	object := func(name string) publishedConfigMap {
		return publishedConfigMap{
			APIVersion: "v1", Kind: "ConfigMap",
			Metadata: configMetadata{
				Name: name, Namespace: openBaoNamespace, UID: uuid.NewString(), ResourceVersion: "1",
				Labels:      map[string]string{"app.kubernetes.io/managed-by": "Helm"},
				Annotations: map[string]string{"meta.helm.sh/release-name": "openbao", "meta.helm.sh/release-namespace": openBaoNamespace},
			},
		}
	}
	pki := object(trustManagerPublicMap)
	pki.Metadata.Namespace = trustManagerNamespace
	pki.Metadata.Annotations = map[string]string{
		"meta.helm.sh/release-name":      "trust-manager",
		"meta.helm.sh/release-namespace": trustManagerNamespace,
		trustManagerPKIUID:               pki.Metadata.UID,
		trustManagerPKIDigest:            trustManagerFixtureDigest(t, anchors),
	}
	pki.Immutable, pki.Data = true, anchors
	current := object(platformLoginMap)
	var mu sync.Mutex
	writes := 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.RequestURI() != openBaoConfigMaps+platformLoginMap || r.Header.Get("Authorization") != "Bearer fixture" {
			t.Error("unexpected JWT publication target")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.Method {
		case http.MethodGet:
			writeBaoFixtureJSON(w, current)
		case http.MethodPatch:
			writes++
			var update publishedConfigMap
			if current.Immutable || r.Header.Get("Content-Type") != "application/merge-patch+json" ||
				json.NewDecoder(r.Body).Decode(&update) != nil || update.Metadata.UID != current.Metadata.UID ||
				update.Metadata.ResourceVersion != current.Metadata.ResourceVersion || !update.Immutable || len(update.BinaryData) != 0 {
				t.Error("missing UID and resourceVersion compare-and-swap")
				w.WriteHeader(http.StatusConflict)
				return
			}
			maps.Copy(current.Metadata.Annotations, update.Metadata.Annotations)
			current.Immutable, current.Metadata.ResourceVersion, current.Data = true, "2", update.Data
			// Publication has to read the sealed result even if the write reply is lost.
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			t.Error("unexpected JWT profile operation")
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	api := kubernetesAPI{client: server.Client(), origin: *origin, token: "fixture"}
	for range 2 {
		if err := api.publishPlatformLogin(t.Context(), pki, unifiedKindPKIProfile); err != nil {
			t.Fatal(err)
		}
	}
	h, p, w, wp, err := platformLoginDigests(anchors["kaname-server.ca.crt"])
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	docs := maps.Clone(current.Data)
	annotations := maps.Clone(current.Metadata.Annotations)
	mu.Unlock()
	expected, err := platformLoginDocuments(anchors["kaname-server.ca.crt"])
	if err != nil {
		t.Fatal(err)
	}
	for key, data := range docs {
		if strings.Contains(data, "BEGIN CERTIFICATE") || strings.Contains(data, "skip_jwks_validation") {
			t.Fatalf("unexpected public JWT material in %s", key)
		}
	}
	if len(docs) != 7 || docs["openbao-pki.uid"] != pki.Metadata.UID ||
		docs["openbao-pki.sha256"] != pki.Metadata.Annotations[trustManagerPKIDigest] ||
		docs["kaname-ca.sha256"] != digest([]byte(anchors["kaname-server.ca.crt"])) ||
		docs["jwt-config.sha256"] != digest([]byte(expected["jwt-config.json"])) ||
		annotations["iori.pro-robotech.io/jwt-revision-digest"] != h ||
		annotations["iori.pro-robotech.io/openbao-profile-digest"] != p ||
		annotations["iori.pro-robotech.io/workload-jwt-revision-digest"] != w ||
		annotations["iori.pro-robotech.io/openbao-workload-profile-digest"] != wp {
		t.Fatal("JWT public material does not match the installed authorities")
	}
	for label, modify := range map[string]func(*publishedConfigMap){
		"another PKI lifetime": func(c *publishedConfigMap) { c.Metadata.UID = uuid.NewString() },
		"foreign owner":        func(c *publishedConfigMap) { c.Metadata.Annotations["meta.helm.sh/release-name"] = "openbao-materials" },
		"mutable PKI":          func(c *publishedConfigMap) { c.Immutable = false },
		"other issuer":         func(c *publishedConfigMap) { c.Data["kaname-server.ca.crt"] = anchors["openbao-server.ca.crt"] },
	} {
		changed := pki
		changed.Metadata.Annotations = maps.Clone(changed.Metadata.Annotations)
		changed.Data = maps.Clone(changed.Data)
		modify(&changed)
		if err := api.publishPlatformLogin(t.Context(), changed, unifiedKindPKIProfile); err == nil {
			t.Errorf("accepted %s", label)
		}
	}
	mu.Lock()
	delete(current.Metadata.Annotations, "iori.pro-robotech.io/jwt-revision-digest")
	mu.Unlock()
	if err := api.publishPlatformLogin(t.Context(), pki, unifiedKindPKIProfile); err == nil {
		t.Fatal("accepted missing profile digest")
	}
	mu.Lock()
	defer mu.Unlock()
	if writes != 1 {
		t.Fatalf("expected one publication across replays and conflicts, got %d", writes)
	}
}
