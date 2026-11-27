// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/ioricred"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
	"google.golang.org/protobuf/proto"
)

func TestCommandsUseSignedFileCredential(t *testing.T) {
	directory := protectedFixtureDir(t)
	t.Setenv("XDG_CONFIG_HOME", directory)
	profiles := filepath.Join(directory, "iori", "profiles")
	if err := os.MkdirAll(profiles, 0700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(profiles, "kaname.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}))
	token := signedFixture(t, private)
	tokenPath := filepath.Join(directory, "token")
	writeFixture(t, tokenPath, []byte(token))
	t.Setenv("IORI_TOKEN_FILE", tokenPath)
	const environmentID = "ien-0123456789abcdefg"
	const declaration = `{"schemaVersion":"1","components":[{"componentId":"web","kind":"web"}]}`
	operationID := ids.NewID("ior")
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("request lacked the verified file credential")
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/operations/" + operationID:
			fmt.Fprintf(w, `{"id":%q,"done":true,"createdAt":"2026-11-28T00:00:00Z","modifiedAt":"2026-11-28T00:00:00Z",`+
				`"response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.ReplaceSpecReceipt","committedAt":"2026-11-28T00:00:00Z",`+
				`"address":{"accountId":"account","projectId":"project","applicationId":"iap-0123456789abcdefg","environmentId":%q},`+
				`"revision":"7","result":"saved"}}`, operationID, environmentID)
		case "/iori/v1/environments/" + environmentID + ":validateSpec":
			if r.Method != http.MethodPost || r.Header.Get("Idempotency-Key") != "" {
				t.Error("validation was sent as a mutation")
			}
			fmt.Fprint(w, `{"valid":true,"normalizationVersion":"1","spec":`+declaration+`}`)
		default:
			t.Error("unexpected command request")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	writeFixture(t, filepath.Join(profiles, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	profileJSON, err := json.Marshal(profile{
		APIURL: server.URL, CAFile: "ca.pem", Issuer: "https://kaname.invalid", Audience: "iori-fixture", PortalClientID: "fixture-cli",
		Keys: []ioricred.KeyConfig{{ID: "test-key", Algorithm: "EdDSA", PEMFile: "kaname.pem"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(profiles, "fixture.json"), profileJSON)
	t.Setenv("IORI_PROFILE", "fixture")
	specPath := filepath.Join(directory, "spec.json")
	writeFixture(t, specPath, []byte(declaration))
	var out, diagnostics bytes.Buffer
	if code := run(t.Context(), []string{"operation", "get", "--id", operationID}, &out, &diagnostics); code != 0 ||
		!strings.Contains(out.String(), `"operation":`) || !strings.Contains(out.String(), operationID) || diagnostics.Len() != 0 {
		t.Fatalf("operation get failed with code %d, diagnostics %s", code, diagnostics.String())
	}
	out.Reset()
	if code := run(t.Context(), []string{"spec", "validate", "--env", environmentID, "--spec", specPath}, &out, &diagnostics); code != 0 ||
		!strings.Contains(out.String(), `"normalizationVersion":"1"`) || calls.Load() != 2 {
		t.Fatalf("spec validate failed with code %d, diagnostics %s", code, diagnostics.String())
	}
	writeFixture(t, specPath, []byte(`{"schemaVersion":"1","schemaVersion":"1"}`))
	out.Reset()
	if code := run(t.Context(), []string{"spec", "validate", "--env", environmentID, "--spec", specPath}, &out, &diagnostics); code != 2 ||
		out.Len() != 0 || calls.Load() != 2 {
		t.Fatalf("invalid local declaration reached HTTPS, code %d", code)
	}
	t.Setenv("IORI_TOKEN_FILE", filepath.Join(directory, "missing-token"))
	diagnostics.Reset()
	if code := run(t.Context(), []string{"operation", "get", "--id", operationID}, &out, &diagnostics); code != 3 ||
		out.Len() != 0 || calls.Load() != 2 || strings.Contains(diagnostics.String(), "missing-token") {
		t.Fatalf("file credential failure did not stop the call, code %d", code)
	}
}

func TestDeclarationWireAndResultPreservePresence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spec.json")
	for _, input := range []string{
		`{"schemaVersion":"1","components":[{"componentId":"web","kind":"web","args":{}}]}`,
		`{"schemaVersion":"1","components":[{"componentId":"web","kind":"web","replicas":1.00000000000000001}]}`,
	} {
		writeFixture(t, path, []byte(input))
		if result, err := readSpec(path); err == nil || result != nil {
			t.Fatal("CLI accepted a declaration that the HTTP edge rejects")
		}
	}
	var out bytes.Buffer
	status := &ioriv1.RevisionStatus{State: "spec_absent", Result: "wait", Revision: proto.Int64(0)}
	if err := writeResult(&out, "status", status); err != nil || !strings.Contains(out.String(), `"diagnostics":[]`) ||
		strings.Contains(out.String(), `"latestServingObservations"`) {
		t.Fatalf("status JSON omitted a required array or added an optional field: %s", out.String())
	}
	out.Reset()
	partial := &ioriv1.RevisionStatus{
		State: "partial", Result: "wait", Revision: proto.Int64(7), NextAction: "wait",
		LastObservation: &ioriv1.UserObservation{Components: []*ioriv1.ComponentStatus{
			{ComponentId: "web", Route: &ioriv1.RouteStatus{State: "unverified"}},
		}},
		LatestServingObservations: []*ioriv1.RouteServingObservation{{Fresh: proto.Bool(false)}},
	}
	if err := writeResult(&out, "status", partial); err != nil || !strings.Contains(out.String(), `"readyComponents":[]`) ||
		!strings.Contains(out.String(), `"observedImages":[]`) || strings.Count(out.String(), `"servingRevisions":[]`) != 2 ||
		strings.Contains(out.String(), `"matchingReadyReplicas"`) || strings.Contains(out.String(), `"lastVerified"`) {
		t.Fatalf("status JSON changed required nested lists or optional fields: %s", out.String())
	}
	out.Reset()
	value := &ioriv1.ValidateSpecReply{Spec: &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{
		{ComponentId: "web", Args: &ioriv1.StringValues{}},
	}}}
	if err := writeResult(&out, "spec validate", value); err != nil || !strings.Contains(out.String(), `"args":{"values":[]}`) {
		t.Fatalf("spec JSON lost explicit empty args: %s", out.String())
	}
}

func signedFixture(t *testing.T, key ed25519.PrivateKey) string {
	t.Helper()
	return signedFixtureForUser(t, key, "fixture-user")
}

func signedFixtureForUser(t *testing.T, key ed25519.PrivateKey, subject string) string {
	t.Helper()
	now := time.Now().Unix()
	claims, err := json.Marshal(map[string]any{
		"iss": "https://kaname.invalid", "aud": []string{"iori-fixture"}, "sub": subject, "jti": "fixture-token",
		"iat": now - 10, "nbf": now - 10, "exp": now + 60,
		"kaname_principal_type": "user", "kaname_principal_id": subject, "client_id": "fixture-cli",
		"acr": "2", "auth_time": now - 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	input := encode([]byte(`{"typ":"at+jwt","alg":"EdDSA","kid":"test-key"}`)) + "." + encode(claims)
	return input + "." + encode(ed25519.Sign(key, []byte(input)))
}

func protectedFixtureDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeFixture(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}
