// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioricred"
)

func TestDeployAndResumePinnedTLSMutation(t *testing.T) {
	directory := protectedFixtureDir(t)
	t.Setenv("XDG_CONFIG_HOME", directory)
	t.Setenv("IORI_PROFILE", "fixture")
	profileDir := filepath.Join(directory, "iori", "profiles")
	if err := os.MkdirAll(profileDir, 0700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(profileDir, "kaname.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	token := signedFixture(t, private)
	tokenPath := filepath.Join(directory, "token")
	writeFixture(t, tokenPath, []byte(token))
	t.Setenv("IORI_TOKEN_FILE", tokenPath)
	const environmentID = "ien-0123456789abcdefg"
	const writePrecondition = "opaque-fixture-cas"
	const correlation = "fd88fefa-73bd-4759-a97f-e64a3b42a76c"
	operationID := ids.NewID("ior")
	operation := fmt.Sprintf(`{"id":%q,"done":true,"createdAt":"2026-11-28T00:00:00Z","modifiedAt":"2026-11-28T00:00:00Z",`+
		`"response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.ReplaceSpecReceipt","committedAt":"2026-11-28T00:00:00Z",`+
		`"address":{"accountId":"account","projectId":"project","applicationId":"iap-0123456789abcdefg","environmentId":%q},`+
		`"revision":"7","result":"saved"}}`, operationID, environmentID)
	intentPath := filepath.Join(directory, "intent.json")
	var seenPath atomic.Bool
	var mu sync.Mutex
	var firstBody []byte
	var firstKey string
	var calls, mutations atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("request did not use the bound credential")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", correlation)
		switch r.URL.Path {
		case "/iori/v1/environments/" + environmentID + ":replaceSpec":
			mu.Lock()
			defer mu.Unlock()
			key := r.Header.Get("Idempotency-Key")
			if r.Method != http.MethodPost || r.URL.RawQuery != "" || key == "" || !seenPath.Load() {
				t.Error("mutation was sent without its prior journal announcement or exact request envelope")
			}
			raw, err := os.ReadFile(intentPath)
			var record cliintent.Record
			if err != nil || json.Unmarshal(raw, &record) != nil || record.IdempotencyKey != key ||
				record.WritePrecondition != writePrecondition || record.Actor.SubjectID != "user:fixture-user" ||
				record.Target.EnvironmentID != environmentID || record.Target.AccountID != "" || bytes.Contains(raw, []byte(token)) {
				t.Error("intent was not persisted with the expected CI identity and target before the request")
			}
			body, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Contains(body, []byte(writePrecondition)) {
				t.Error("mutation did not include the saved precondition")
			}
			var request struct {
				Spec struct {
					SchemaVersion    string
					DatabaseRequests []struct{ ID, Class string }
				}
			}
			if err := json.Unmarshal(body, &request); err != nil || request.Spec.SchemaVersion != "2" ||
				len(request.Spec.DatabaseRequests) != 1 || request.Spec.DatabaseRequests[0].ID != "notes-db" ||
				request.Spec.DatabaseRequests[0].Class != "postgres-small" {
				t.Error("YAML declaration lost its database request in the deployed JSON")
			}
			if mutations.Add(1) == 1 {
				firstKey, firstBody = key, body
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error("cannot simulate a lost response")
					return
				}
				_ = conn.Close()
				return
			}
			if firstKey != key || !bytes.Equal(firstBody, body) {
				t.Error("resume changed the original key or body")
			}
			fmt.Fprint(w, operation)
		case "/iori/v1/environments/" + environmentID + "/status":
			if r.Method != http.MethodGet || r.URL.RawQuery != "revision=7" || r.Header.Get("Idempotency-Key") != "" {
				t.Error("wait did not use a read pinned to the receipt revision")
			}
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"code":7,"message":"denied","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo",`+
				`"reason":"FORBIDDEN_ACTION","domain":"iori.kacho.cloud"}]}`)
		case "/operations/" + operationID:
			if r.Method != http.MethodGet || r.Header.Get("Idempotency-Key") != "" {
				t.Error("known operation was not recovered by an authorized read")
			}
			fmt.Fprint(w, operation)
		default:
			t.Errorf("unexpected workflow request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	writeFixture(t, filepath.Join(profileDir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	profileJSON, err := json.Marshal(profile{
		APIURL: server.URL, CAFile: "ca.pem", Issuer: "https://kaname.invalid", Audience: "iori-fixture", PortalClientID: "fixture-cli",
		Keys: []ioricred.KeyConfig{{ID: "test-key", Algorithm: "EdDSA", PEMFile: "kaname.pem"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(profileDir, "fixture.json"), profileJSON)
	specPath := filepath.Join(directory, "iori.yaml")
	writeFixture(t, specPath, []byte(`schemaVersion: "2"
databaseRequests:
  - id: notes-db
    class: postgres-small
components:
  - componentId: web
    kind: web
`))
	preconditionPath := filepath.Join(directory, "precondition.json")
	writeFixture(t, preconditionPath, fmt.Appendf(nil, `{"apiOrigin":%q,"environmentId":%q,"writePrecondition":%q}`, server.URL, environmentID, writePrecondition))

	var out bytes.Buffer
	diagnostics := &intentLog{path: intentPath, seen: &seenPath}
	if code := run(t.Context(), []string{"deploy", "--env", "env/" + environmentID, "--spec", specPath,
		"--intent-file", intentPath, "--write-precondition-file", preconditionPath}, &out, diagnostics); code != 10 || out.Len() != 0 || calls.Load() != 1 {
		t.Fatalf("lost response did not leave a recoverable intent, code %d, diagnostics %s", code, diagnostics.String())
	}
	writeFixture(t, tokenPath, []byte(signedFixtureForUser(t, private, "other-user")))
	diagnostics.Reset()
	if code := run(t.Context(), []string{"resume", "--intent-file", intentPath}, &out, diagnostics); code != 3 || calls.Load() != 1 || out.Len() != 0 {
		t.Fatalf("different authorized identity reached HTTPS, code %d, diagnostics %s", code, diagnostics.String())
	}
	writeFixture(t, tokenPath, []byte(token))
	diagnostics.Reset()
	seenPath.Store(false)
	if code := run(t.Context(), []string{"resume", "--intent-file", intentPath, "--wait"}, &out, diagnostics); code != 4 ||
		!strings.Contains(out.String(), operationID) || !strings.Contains(out.String(), `"revision":"7"`) ||
		strings.Contains(out.String(), `"status":`) || mutations.Load() != 2 || calls.Load() != 3 {
		t.Fatalf("exact replay and denied wait did not retain the receipt, code %d, diagnostics %s", code, diagnostics.String())
	}
	if err := os.Remove(specPath); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	diagnostics.Reset()
	if code := run(t.Context(), []string{"resume", "--intent-file", intentPath}, &out, diagnostics); code != 0 ||
		!strings.Contains(out.String(), operationID) || mutations.Load() != 2 || calls.Load() != 4 {
		t.Fatalf("known operation was not recovered without its original spec, code %d, diagnostics %s", code, diagnostics.String())
	}
}

type intentLog struct {
	bytes.Buffer
	path string
	seen *atomic.Bool
}

func (log *intentLog) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(log.path)) {
		log.seen.Store(true)
	}
	return log.Buffer.Write(p)
}
