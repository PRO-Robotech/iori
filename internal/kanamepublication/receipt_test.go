// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanamepublication

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const (
	receiptFixtureUID           = "77409a67-8f2b-4859-acc4-e1717f89a629"
	receiptFixtureFederation    = `{"issuer":"https://kubernetes.default.svc.cluster.local"}`
	receiptFixtureFederationSHA = "d7cb901b8bd2e1cc1b25280b7b5427da6172cc8b794b1bedb4201766f45db909"
)

var (
	receiptFixtureDelivery = receiptDelivery{
		profile:     receiptProjectedProfile,
		intent:      "sha256:" + strings.Repeat("a", 64),
		fingerprint: "sha256:b24bdf0a20a4567f69184f3c369dd05e21c128aeceb544f368e7fd953bb8c84a",
	}
	receiptFixtureBinding = receiptBinding{
		Fingerprint: receiptFixtureDelivery.fingerprint,
		SystemID:    "7765162061729472642",
		DatabaseOID: "16384",
	}
	receiptFixtureOrigin = receiptOrigin{Revision: "1", Digest: "sha256:" + strings.Repeat("b", 64), Catalog: strings.Repeat("c", 64)}
)

func receiptFixtureMetadata() map[string]any {
	return map[string]any{
		"name": receiptName, "namespace": receiptNamespace, "uid": receiptFixtureUID, "resourceVersion": "210",
		"labels": map[string]string{"app.kubernetes.io/managed-by": "Helm"},
		"annotations": map[string]string{
			"meta.helm.sh/release-name":                     receiptRelease,
			"meta.helm.sh/release-namespace":                receiptNamespace,
			"kaname.cloud/publication-profile":              receiptFixtureDelivery.profile,
			"kaname.cloud/publication-delivery-fingerprint": receiptFixtureDelivery.intent,
		},
		"finalizers": []string{"example.test/owner"},
	}
}

func receiptFixtureWrite(t *testing.T, work *os.Root, name string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := work.WriteFile(name, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func receiptFixtureWork(t *testing.T) *os.Root {
	t.Helper()
	work, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { work.Close() })
	return work
}

func receiptFixtureWitness(t *testing.T, work *os.Root, name, phase string, head int64, origin *receiptOrigin) {
	t.Helper()
	receiptFixtureWrite(t, work, name, map[string]any{
		"systemIdentifier": receiptFixtureBinding.SystemID, "databaseOID": receiptFixtureBinding.DatabaseOID,
		"head": head, "phase": phase, "origin": origin,
	})
}

func receiptFixtureTLS(t *testing.T, handler http.Handler) receiptKube {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	endpoint, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(endpoint.Host)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	data := filepath.Join(directory, "..projection")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..projection", filepath.Join(directory, "..data")); err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	for name, raw := range map[string][]byte{"ca.crt": ca, "token": []byte("test.projection.token\n")} {
		if err := os.WriteFile(filepath.Join(data, name), raw, 0o440); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("..data/"+name, filepath.Join(directory, name)); err != nil {
			t.Fatal(err)
		}
	}
	kube, err := receiptOpenKube(host, port, directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kube.client.CloseIdleConnections)
	return kube
}

func TestReceiptHTTPSClaimSealAndReadOnlyRerun(t *testing.T) {
	ctx := t.Context()
	work := receiptFixtureWork(t)
	owner := t.TempDir()
	if err := os.WriteFile(filepath.Join(owner, catalogFederationFile), []byte(receiptFixtureFederation), 0o600); err != nil {
		t.Fatal(err)
	}
	delivery, err := newReceiptDelivery(receiptProjectedProfile, receiptFixtureDelivery.intent,
		strings.Repeat("f", 64), receiptFixtureFederationSHA, owner)
	if err != nil || delivery != receiptFixtureDelivery {
		t.Fatalf("unexpected projected receipt binding: %v", err)
	}
	receiptFixtureWitness(t, work, "inspect.json", "uninitialized", 0, nil)
	metadata := receiptFixtureMetadata()
	var data map[string]string
	var sealed bool
	var gets, puts int
	var mu sync.Mutex
	kube := receiptFixtureTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.TLS == nil || r.URL.RequestURI() != receiptAPIPath || r.Header.Get("Authorization") != "Bearer test.projection.token" ||
			r.Header.Get("Accept") != "application/json" || r.Header.Get("Cache-Control") != "no-store" {
			t.Error("unexpected receipt request")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.Method {
		case http.MethodGet:
			gets++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"apiVersion": "v1", "kind": "ConfigMap", "metadata": metadata, "data": data, "immutable": sealed,
			})
		case http.MethodPut:
			puts++
			var proposed receiptConfigMap
			var m map[string]json.RawMessage
			if r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&proposed) != nil ||
				json.Unmarshal(proposed.Metadata, &m) != nil || string(m["finalizers"]) != `["example.test/owner"]` ||
				string(m["resourceVersion"]) != fmt.Sprintf("%q", metadata["resourceVersion"]) || string(m["uid"]) != fmt.Sprintf("%q", receiptFixtureUID) {
				t.Error("PUT lost the original metadata/CAS preconditions")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			sealing := puts > 2
			want := receiptFixtureBinding.data()
			if sealing {
				want = receiptFixtureOrigin.data(receiptFixtureBinding)
			}
			if !maps.Equal(proposed.Data, want) || proposed.Immutable != sealing {
				t.Error("invalid receipt update")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			metadata["resourceVersion"] = fmt.Sprint(210 + puts)
			if puts == 1 || puts == 3 {
				w.WriteHeader(http.StatusConflict)
				return
			}
			data, sealed = proposed.Data, proposed.Immutable
			// Simulate a write that succeeded but whose reply could not confirm it.
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			t.Error("unexpected receipt method")
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	if err := kube.run(ctx, work, "claim", delivery); err != nil {
		t.Fatal(err)
	}
	var intent receiptIntent
	mode, err := work.ReadFile("mode")
	if err != nil || string(mode) != "unpublished\n" || receiptReadJSON(work, "intent.json", &intent) != nil ||
		intent.Mode != "unpublished" || intent.UID != receiptFixtureUID || intent.receiptBinding != receiptFixtureBinding {
		t.Fatal("claim did not publish the confirmed local intent")
	}
	for _, resumed := range []struct {
		phase  string
		head   int64
		origin *receiptOrigin
		mode   string
	}{
		{"prepared", 0, nil, "unpublished"},
		{"active", 1, &receiptFixtureOrigin, "published"},
	} {
		receiptFixtureWitness(t, work, "inspect.json", resumed.phase, resumed.head, resumed.origin)
		if err := kube.run(ctx, work, "claim", delivery); err != nil {
			t.Fatal(err)
		}
		if err := receiptReadJSON(work, "intent.json", &intent); err != nil {
			t.Fatal(err)
		}
		if intent.Mode != resumed.mode || intent.UID != receiptFixtureUID || intent.receiptBinding != receiptFixtureBinding {
			t.Fatalf("claim from %s did not reuse the receipt in %s mode", resumed.phase, resumed.mode)
		}
	}
	receiptFixtureWitness(t, work, "confirm.json", "active", 1, &receiptFixtureOrigin)
	receiptFixtureWrite(t, work, "publication.json", receiptBootstrap{Action: "bootstrap-publication", Revision: 1,
		Digest: receiptFixtureOrigin.Digest, Catalog: receiptFixtureOrigin.Catalog})
	receiptFixtureWrite(t, work, "verified-publication.json", map[string]any{
		"action": "verify-full", "revision": 1, "digest": receiptFixtureOrigin.Digest,
		"identity": map[string]string{"CatalogID": receiptFixtureOrigin.Catalog, "ModelID": "test"},
	})
	if err := kube.run(ctx, work, "seal", delivery); err != nil {
		t.Fatal(err)
	}
	// The next startup may observe a newer active publication. It validates the
	// sealed origin and reads the existing ConfigMap without rewriting it.
	receiptFixtureWitness(t, work, "inspect.json", "active", 5, &receiptFixtureOrigin)
	receiptFixtureWitness(t, work, "confirm.json", "active", 5, &receiptFixtureOrigin)
	receiptFixtureWrite(t, work, "verified-publication.json", map[string]any{
		"action": "verify-full", "revision": 4, "digest": "sha256:" + strings.Repeat("d", 64),
		"identity": map[string]string{"CatalogID": strings.Repeat("e", 64)},
	})
	if err := work.Remove("publication.json"); err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"claim", "seal"} {
		if err := kube.run(ctx, work, step, delivery); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if gets != 10 || puts != 4 {
		t.Fatalf("unexpected request counts: GET=%d PUT=%d", gets, puts)
	}
}

func TestProjectedReceiptRequiresBothPinsAndBindsFederationBytes(t *testing.T) {
	owner := t.TempDir()
	path := filepath.Join(owner, catalogFederationFile)
	bootstrapSHA := strings.Repeat("f", 64)
	if err := os.WriteFile(path, []byte(receiptFixtureFederation), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, pins := range [][2]string{
		{"", receiptFixtureFederationSHA}, {bootstrapSHA, ""}, {bootstrapSHA, strings.Repeat("0", 64)},
	} {
		if _, err := newReceiptDelivery(receiptProjectedProfile, receiptFixtureDelivery.intent, pins[0], pins[1], owner); err == nil {
			t.Fatal("missing or invalid projected pin was accepted")
		}
	}
	if _, err := newReceiptDelivery(receiptLegacyProfile, receiptFixtureDelivery.intent, bootstrapSHA, receiptFixtureFederationSHA, owner); err == nil {
		t.Fatal("legacy profile ignored projected pins")
	}
	changedBootstrap, err := newReceiptDelivery(receiptProjectedProfile, receiptFixtureDelivery.intent,
		strings.Repeat("1", 64), receiptFixtureFederationSHA, owner)
	if err != nil || changedBootstrap.fingerprint == receiptFixtureDelivery.fingerprint {
		t.Fatalf("receipt did not bind the bootstrap pin: %v", err)
	}
	other := []byte(receiptFixtureFederation + "\n")
	if err := os.WriteFile(path, other, 0o600); err != nil {
		t.Fatal(err)
	}
	changedFederation, err := newReceiptDelivery(receiptProjectedProfile, receiptFixtureDelivery.intent,
		bootstrapSHA, fmt.Sprintf("%x", sha256.Sum256(other)), owner)
	if err != nil || changedFederation.fingerprint == receiptFixtureDelivery.fingerprint {
		t.Fatalf("receipt did not bind the federation pin: %v", err)
	}
	if _, err := newReceiptDelivery(receiptProjectedProfile, receiptFixtureDelivery.intent, bootstrapSHA, receiptFixtureFederationSHA, owner); err == nil {
		t.Fatal("receipt accepted mismatched federation bytes")
	}
}

func TestReceiptRefusesDrift(t *testing.T) {
	for _, name := range []string{
		"wrong owner", "controller owner", "wrong profile", "legacy runner", "wrong fingerprint", "conflicting claim",
		"claimed replacement", "binary data",
		"unclaimed prepared database", "unclaimed published database", "unclaimed advanced database",
		"sealed origin changed", "sealed database identity changed", "sealed legacy fingerprint",
	} {
		t.Run(name, func(t *testing.T) {
			work := receiptFixtureWork(t)
			receiptFixtureWitness(t, work, "inspect.json", "uninitialized", 0, nil)
			metadata := receiptFixtureMetadata()
			object := map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": metadata}
			annotations := metadata["annotations"].(map[string]string)
			delivery := receiptFixtureDelivery
			switch name {
			case "wrong owner":
				annotations["meta.helm.sh/release-name"] = "foreign"
			case "controller owner":
				metadata["ownerReferences"] = []map[string]string{{"name": "foreign"}}
			case "wrong profile":
				annotations["kaname.cloud/publication-profile"] = receiptLegacyProfile
			case "legacy runner":
				var err error
				delivery, err = newReceiptDelivery(receiptLegacyProfile, receiptFixtureDelivery.intent, "", "", "")
				if err != nil {
					t.Fatal(err)
				}
			case "wrong fingerprint":
				annotations["kaname.cloud/publication-delivery-fingerprint"] = receiptFixtureOrigin.Digest
			case "conflicting claim":
				object["data"] = map[string]string{"unexpected": "claim"}
			case "binary data":
				object["binaryData"] = map[string]string{"unexpected": "AQ=="}
			case "unclaimed prepared database":
				receiptFixtureWitness(t, work, "inspect.json", "prepared", 0, nil)
			case "unclaimed published database":
				receiptFixtureWitness(t, work, "inspect.json", "active", 1, &receiptFixtureOrigin)
			case "unclaimed advanced database":
				receiptFixtureWitness(t, work, "inspect.json", "active", 2, &receiptFixtureOrigin)
			case "sealed origin changed", "sealed database identity changed", "sealed legacy fingerprint":
				receiptFixtureWitness(t, work, "inspect.json", "active", 2, &receiptFixtureOrigin)
				sealed := receiptFixtureOrigin.data(receiptFixtureBinding)
				switch name {
				case "sealed origin changed":
					sealed["digest"] = receiptFixtureBinding.Fingerprint
				case "sealed database identity changed":
					sealed["databaseOID"] = "42"
				case "sealed legacy fingerprint":
					sealed["deliveryFingerprint"] = receiptFixtureDelivery.intent
				}
				object["data"], object["immutable"] = sealed, true
			}
			var puts int
			var mu sync.Mutex
			kube := receiptFixtureTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodPut {
					puts++
					if name != "claimed replacement" {
						t.Error("attempted to overwrite drift")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					metadata["uid"] = "4548aa96-d0b8-4f9b-8cbc-638dd81ab77b"
					object["data"] = receiptFixtureBinding.data()
					w.WriteHeader(http.StatusConflict)
					return
				}
				_ = json.NewEncoder(w).Encode(object)
			}))
			err := kube.run(t.Context(), work, "claim", delivery)
			mu.Lock()
			defer mu.Unlock()
			if err == nil || (name == "claimed replacement" && (puts != 1 || !strings.Contains(err.Error(), "replaced"))) {
				t.Fatalf("claim accepted drift or retried a replacement: %v", err)
			}
			if _, err := work.Stat("intent.json"); !os.IsNotExist(err) {
				t.Fatalf("claim wrote an intent despite drift: %v", err)
			}
		})
	}
}

func TestReceiptRejectsInvalidInputBeforeKubernetes(t *testing.T) {
	valid := `{"systemIdentifier":"7765162061729472642","databaseOID":"16384","phase":"uninitialized","head":0,"origin":null}`
	for _, raw := range []string{
		strings.Replace(valid, `"head":0`, `"head":0,"h\u0065ad":0`, 1),
		strings.Replace(valid, `"head":0`, `"Head":0`, 1),
		strings.Replace(valid, `"head":0`, `"head":false`, 1),
		strings.Replace(valid, `"head":0`, `"head":null`, 1),
		strings.Replace(valid, `"origin":null`, `"origin":{"x":0,"x":1}`, 1),
		valid + ` {}`,
		valid + strings.Repeat(" ", receiptLimit),
	} {
		work := receiptFixtureWork(t)
		if err := work.WriteFile("inspect.json", []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := (receiptKube{}).run(t.Context(), work, "claim", receiptFixtureDelivery); err == nil {
			t.Fatal("invalid witness was accepted")
		}
	}
	if err := RunReceipt(context.Background(), []string{"publish"}); err == nil {
		t.Fatal("invalid receipt phase was accepted")
	}
}

func TestReceiptRejectsSealWitnessDriftBeforeKubernetes(t *testing.T) {
	for _, name := range []string{
		"database changed", "bootstrap digest changed", "verification catalog changed", "verification digest changed",
		"wrong verification action", "wrong verification revision", "boolean verification revision", "unsealed advanced head",
	} {
		t.Run(name, func(t *testing.T) {
			work := receiptFixtureWork(t)
			intent := receiptIntent{receiptBinding: receiptFixtureBinding, UID: receiptFixtureUID, Mode: "published"}
			bootstrap := receiptBootstrap{Action: "bootstrap-publication", Revision: 1,
				Digest: receiptFixtureOrigin.Digest, Catalog: receiptFixtureOrigin.Catalog}
			action, digest, catalog := "verify-full", receiptFixtureOrigin.Digest, receiptFixtureOrigin.Catalog
			var revision any = 1
			var head int64 = 1
			switch name {
			case "database changed":
				intent.DatabaseOID = "42"
			case "bootstrap digest changed":
				bootstrap.Digest = receiptFixtureBinding.Fingerprint
			case "verification catalog changed":
				catalog = strings.Repeat("e", 64)
			case "verification digest changed":
				digest = receiptFixtureBinding.Fingerprint
			case "wrong verification action":
				action = "stage-full"
			case "wrong verification revision":
				revision = 2
			case "boolean verification revision":
				revision = true
			case "unsealed advanced head":
				head = 2
			}
			receiptFixtureWitness(t, work, "confirm.json", "active", head, &receiptFixtureOrigin)
			receiptFixtureWrite(t, work, "intent.json", intent)
			receiptFixtureWrite(t, work, "publication.json", bootstrap)
			receiptFixtureWrite(t, work, "verified-publication.json", map[string]any{
				"action": action, "revision": revision, "digest": digest,
				"identity": map[string]string{"CatalogID": catalog},
			})
			if err := (receiptKube{}).run(t.Context(), work, "seal", receiptFixtureDelivery); err == nil {
				t.Fatal("seal accepted a drifting witness")
			}
		})
	}
}

func TestReceiptSealRefusesReplacementAndConflictingData(t *testing.T) {
	for _, name := range []string{"replacement", "conflicting claim", "conflicting sealed receipt"} {
		t.Run(name, func(t *testing.T) {
			work := receiptFixtureWork(t)
			receiptFixtureWitness(t, work, "confirm.json", "active", 1, &receiptFixtureOrigin)
			receiptFixtureWrite(t, work, "intent.json", receiptIntent{
				receiptBinding: receiptFixtureBinding, UID: receiptFixtureUID, Mode: "published",
			})
			receiptFixtureWrite(t, work, "publication.json", receiptBootstrap{
				Action: "bootstrap-publication", Revision: 1, Digest: receiptFixtureOrigin.Digest, Catalog: receiptFixtureOrigin.Catalog,
			})
			receiptFixtureWrite(t, work, "verified-publication.json", map[string]any{
				"action": "verify-full", "revision": 1, "digest": receiptFixtureOrigin.Digest,
				"identity": map[string]string{"CatalogID": receiptFixtureOrigin.Catalog},
			})
			metadata := receiptFixtureMetadata()
			object := map[string]any{
				"apiVersion": "v1", "kind": "ConfigMap", "metadata": metadata, "data": receiptFixtureBinding.data(),
			}
			if name == "conflicting claim" {
				object["data"] = map[string]string{"unexpected": "claim"}
			}
			if name == "conflicting sealed receipt" {
				data := receiptFixtureOrigin.data(receiptFixtureBinding)
				data["catalogId"] = strings.Repeat("e", 64)
				object["data"], object["immutable"] = data, true
			}
			var puts int
			var mu sync.Mutex
			kube := receiptFixtureTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if r.Method == http.MethodPut {
					puts++
					if name != "replacement" || puts != 1 {
						t.Error("attempted to overwrite a conflicting receipt")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					metadata["uid"] = "4548aa96-d0b8-4f9b-8cbc-638dd81ab77b"
					object["data"], object["immutable"] = receiptFixtureOrigin.data(receiptFixtureBinding), true
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(object)
			}))
			err := kube.run(t.Context(), work, "seal", receiptFixtureDelivery)
			if err == nil {
				t.Fatal("seal accepted a conflicting receipt")
			}
			mu.Lock()
			defer mu.Unlock()
			if name == "replacement" && (puts != 1 || !strings.Contains(err.Error(), "replaced")) {
				t.Fatalf("seal did not reject the replacement after the update: %v", err)
			}
		})
	}
}

func TestReceiptHTTPResponseChecks(t *testing.T) {
	for _, name := range []string{"redirect", "compressed", "oversized", "duplicate"} {
		t.Run(name, func(t *testing.T) {
			kube := receiptFixtureTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.RequestURI() != receiptAPIPath {
					t.Error("receipt client followed a redirect")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch name {
				case "redirect":
					http.Redirect(w, r, "/unrelated", http.StatusTemporaryRedirect)
				case "compressed":
					w.Header().Set("Content-Encoding", "gzip")
					_, _ = io.WriteString(w, `{}`)
				case "oversized":
					_, _ = io.WriteString(w, strings.Repeat(" ", receiptLimit+1))
				case "duplicate":
					_, _ = io.WriteString(w, `{"metadata":{"uid":"a","uid":"b"}}`)
				}
			}))
			if _, err := kube.read(t.Context(), receiptFixtureDelivery); err == nil || strings.Contains(err.Error(), "test.projection.token") {
				t.Fatalf("unexpected error for invalid Kubernetes response: %v", err)
			}
		})
	}
}
