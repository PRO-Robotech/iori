// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestCNPGKindRecordsEnrollOnlyIntoEmptyChartReservations(t *testing.T) {
	key := func(name string) string {
		v := sha256.Sum256([]byte(name))
		return base64.RawURLEncoding.EncodeToString(v[:])
	}
	hash := func(name string) string { v := sha256.Sum256([]byte(name)); return hex.EncodeToString(v[:]) }
	docs := map[string]*publishedConfigMap{}
	for _, name := range []string{databaseV2PublicMap, databaseV2EndpointMap, CNPGKindPublicMap, CNPGKindAuditEpochMap} {
		ns, release, path := publicTrustTarget(name)
		docs[path] = &publishedConfigMap{APIVersion: "v1", Kind: "ConfigMap", Metadata: configMetadata{Namespace: ns, Name: name, UID: "id-" + name, ResourceVersion: "1",
			Labels: map[string]string{"app.kubernetes.io/managed-by": "Helm"}, Annotations: map[string]string{"meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": ns}}}
	}
	public := docs[openBaoConfigMaps+databaseV2PublicMap]
	public.Immutable = true
	public.Data = map[string]string{"approval.ed25519": key("approval")}
	endpoints := docs[openBaoConfigMaps+databaseV2EndpointMap]
	endpoints.Immutable = true
	endpoints.Data = map[string]string{"cnpg-operator-fence.ed25519": key("operator"), "openbao-platform-database-server.spki.sha256": hash("platform")}
	var mu sync.Mutex
	var writes, requests, tokens int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		requests++
		cm := docs[r.URL.RequestURI()]
		if cm == nil || r.Header.Get("Authorization") != "Bearer fixture" {
			t.Error("wrong path or authentication")
			w.WriteHeader(403)
			return
		}
		if r.Method == http.MethodPatch {
			var patch publishedConfigMap
			if cm.Metadata.Namespace != "prt-cnpg" || cm.Immutable || json.NewDecoder(r.Body).Decode(&patch) != nil || !patch.Immutable ||
				patch.Metadata.ResourceVersion != cm.Metadata.ResourceVersion || patch.Metadata.UID != cm.Metadata.UID || r.Header.Get("Content-Type") != "application/merge-patch+json" {
				t.Error("unscoped update")
				w.WriteHeader(403)
				return
			}
			cm.Immutable = true
			cm.Data = patch.Data
			cm.Metadata.ResourceVersion = "2"
			writes++
		} else if r.Method != http.MethodGet {
			t.Error("unexpected method")
		}
		writeBaoFixtureJSON(w, cm)
	}))
	defer server.Close()
	api := CNPGKindRecords{Origin: server.URL, Client: server.Client(), Token: func(context.Context) (string, error) { tokens++; return "fixture", nil }}
	approval, operator, serverPin, err := api.OpenBao(t.Context())
	if err != nil || approval != key("approval") || operator != key("operator") || serverPin != hash("platform") {
		t.Fatal("lost independent owner pins", err)
	}
	if raw, source, err := api.Epoch(t.Context()); err != nil || raw != "" || source != "" {
		t.Fatal("unexpected initial state")
	}
	pins := map[string]string{"approval.ed25519": approval, "audit.ed25519": key("audit"), "lease.ed25519": key("lease"), "capture.ed25519": key("capture"),
		"reader-server.spki.sha256": hash("reader"), "wal-client.spki.sha256": hash("wal"), "target-client.spki.sha256": hash("target")}
	epoch := `{"version":1}`
	bad := maps.Clone(pins)
	bad["lease.ed25519"] = bad["approval.ed25519"]
	if err := api.Seal(t.Context(), epoch, hash("file"), bad); err == nil {
		t.Fatal("reused a signing key")
	}
	for range 2 {
		if err := api.Seal(t.Context(), epoch, hash("file"), pins); err != nil {
			t.Fatal(err)
		}
	}
	if raw, source, err := api.Epoch(t.Context()); err != nil || raw != epoch || source != hash("file") {
		t.Fatal("failed to read back enrollment")
	}
	if err := api.Seal(t.Context(), epoch, hash("other"), pins); err == nil {
		t.Fatal("overwrote sealed source")
	}
	mu.Lock()
	defer mu.Unlock()
	if requests != tokens || writes != 2 {
		t.Fatalf("requests %d, token reads %d, writes %d", requests, tokens, writes)
	}
}
