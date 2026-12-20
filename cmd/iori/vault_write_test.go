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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ioricred"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
)

const (
	writeVaultEnv = "ien-0123456789abcdefg"
	writeVaultApp = "iap-0123456789abcdefg"
	writeSecretID = "ise-0123456789abcdefg"
	writeConfigID = "icf-0123456789abcdefg"
	writeMarker   = "fixture-value-not-for-output"
	writeValues   = `{"VAR":"` + writeMarker + `","BLANK":""}`
)

func TestVaultCLIWriteRoutes(t *testing.T) {
	for _, kind := range []string{"secret", "config"} {
		item := writeSecretID
		if kind == "config" {
			item = writeConfigID
		}
		collection := "/iori/v1/" + kind + "s"
		for _, tc := range []struct {
			action, method, path, body, result string
			version                            int
		}{
			{"create", http.MethodPost, collection,
				`{"environmentId":"` + writeVaultEnv + `","name":"example","values":{"BLANK":"","VAR":"` + writeMarker + `"}}`, "created", 1},
			{"update", http.MethodPatch, collection + "/" + item,
				`{"expectedVersion":"1","values":{"BLANK":"","VAR":"` + writeMarker + `"}}`, "updated", 3},
			{"delete", http.MethodDelete, collection + "/" + item + "?expectedVersion=1", "", "deleted", 1},
		} {
			t.Run(kind+"/"+tc.action, func(t *testing.T) {
				dir := protectedFixtureDir(t)
				intentPath := filepath.Join(dir, "intent.json")
				valuesPath := filepath.Join(dir, "values.json")
				writeFixture(t, valuesPath, []byte(writeValues))
				opID := ids.NewID("ior")
				var requests atomic.Int32
				var announced atomic.Bool
				configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					key := r.Header.Get("Idempotency-Key")
					payload, err := io.ReadAll(r.Body)
					if err != nil || !announced.Load() || r.Method != tc.method || r.URL.RequestURI() != tc.path ||
						string(payload) != tc.body || len(key) < 16 || (tc.body == "" && r.Header.Get("Content-Type") != "") {
						t.Error("mutation request or saved announcement differs from the contract")
					}
					raw, err := os.ReadFile(intentPath)
					var recorded cliintent.Record
					if err != nil || json.Unmarshal(raw, &recorded) != nil || recorded.IdempotencyKey != key ||
						recorded.Actor.SubjectID != "user:fixture-user" || recorded.Method != tc.method || recorded.Path != tc.path ||
						recorded.Vault == nil || recorded.Vault.Action != tc.action || recorded.BodySHA256 != "" || bytes.Contains(raw, []byte(writeMarker)) {
						t.Error("journal did not pin the exact authorized write before transmission")
					}
					fmt.Fprint(w, vaultCLIReceipt(kind, item, tc.result, tc.version, opID))
				})
				var args []string
				switch tc.action {
				case "create":
					args = []string{"--env", "env/" + writeVaultEnv, "--name", "example", "--values-file", valuesPath}
				case "update":
					args = []string{"--" + kind, kind + "/" + item, "--expected-version", "1", "--values-file", valuesPath}
				case "delete":
					args = []string{"--" + kind, kind + "/" + item, "--expected-version", "1"}
				}
				args = append([]string{kind, tc.action}, args...)
				args = append(args, "--intent-file", intentPath)
				var out bytes.Buffer
				diagnostic := &intentLog{path: intentPath, seen: &announced}
				if code := run(t.Context(), args, &out, diagnostic); code != 0 || requests.Load() != 1 ||
					!strings.Contains(out.String(), opID) || !strings.Contains(out.String(), `"version":"`+strconv.Itoa(tc.version)+`"`) ||
					strings.Contains(out.String()+diagnostic.String(), writeMarker) || strings.Contains(out.String(), "description-must-not-escape") {
					t.Fatalf("Vault mutation exit %d after %d requests", code, requests.Load())
				}
			})
		}
	}
}

func TestVaultCLIResumeChecksOriginalInputAndReceipt(t *testing.T) {
	dir := protectedFixtureDir(t)
	intentPath, valuesPath := filepath.Join(dir, "intent.json"), filepath.Join(dir, "values.json")
	writeFixture(t, valuesPath, []byte(writeValues))
	opID := ids.NewID("ior")
	receipt := vaultCLIReceipt("config", writeConfigID, "updated", 3, opID)
	var requests atomic.Int32
	var mu sync.Mutex
	var firstKey string
	var firstBody []byte
	fixture := configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		call := requests.Add(1)
		if call == 3 {
			if r.Method != http.MethodGet || r.URL.RequestURI() != "/operations/"+opID || r.Header.Get("Idempotency-Key") != "" {
				t.Error("known receipt must be recovered by one authorized read")
			}
			fmt.Fprint(w, receipt)
			return
		}
		if r.Method != http.MethodPatch || r.URL.RequestURI() != "/iori/v1/configs/"+writeConfigID {
			t.Error("retry did not target the original item")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error("cannot read fixture request")
		}
		if call == 1 {
			firstKey, firstBody = r.Header.Get("Idempotency-Key"), body
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error("cannot simulate a lost reply")
				return
			}
			_ = conn.Close()
			return
		}
		if call != 2 || firstKey != r.Header.Get("Idempotency-Key") || !bytes.Equal(firstBody, body) {
			t.Error("retry changed the original body or key")
		}
		fmt.Fprint(w, receipt)
	})
	execute := func(expected, network int, receiptExpected bool, args ...string) {
		t.Helper()
		var out, stderr bytes.Buffer
		got := run(t.Context(), args, &out, &stderr)
		if got != expected || requests.Load() != int32(network) || strings.Contains(out.String()+stderr.String(), writeMarker) ||
			(strings.Contains(out.String(), opID) != receiptExpected) {
			t.Fatalf("Vault command exit %d, expected %d and %d requests, got %d", got, expected, network, requests.Load())
		}
	}
	execute(10, 1, false, "config", "update", "--config", writeConfigID, "--expected-version", "1", "--values-file", valuesPath, "--intent-file", intentPath)
	resume := []string{"resume", "--intent-file", intentPath}
	execute(2, 1, false, append(resume, "--wait")...)
	writeFixture(t, valuesPath, []byte(`{"VAR":"changed","BLANK":""}`))
	execute(2, 1, false, resume...)
	writeFixture(t, valuesPath, []byte(`{ "BLANK": "", "VAR": "`+writeMarker+`" }`))
	writeFixture(t, fixture.tokenPath, []byte(signedFixtureForUser(t, fixture.private, "other-user")))
	execute(3, 1, false, resume...)
	writeFixture(t, fixture.tokenPath, []byte(fixture.token))
	execute(0, 2, true, resume...)
	if err := os.Remove(valuesPath); err != nil {
		t.Fatal(err)
	}
	execute(0, 3, true, resume...)
}

func TestVaultValuesAndGenericOperationRejectUnsafeShapes(t *testing.T) {
	dir := protectedFixtureDir(t)
	source := filepath.Join(dir, "values.json")
	for _, raw := range []string{`{"KEY":null}`, `{"KEY":"a","KEY":"b"}`, `{"KEY":"\ud800"}`, `{"KEY":"a"},"name":"data"`, `[]`, `{}`} {
		writeFixture(t, source, []byte(raw))
		if values, err := readVaultValues(source); err == nil || values != nil {
			t.Fatal("accepted an invalid values document")
		}
	}
	// Canonical wire size determines admission, including large templates.
	write, err := ioriclient.PrepareVaultWrite(vaultinput.Input{
		Kind: "config", Operation: "create", TargetID: writeVaultEnv, Values: map[string]string{"HTML": strings.Repeat("<&>", 20_000)},
	})
	if err != nil || !bytes.Contains(write.Body(), []byte("<&>")) || len(write.Body()) > 256<<10 {
		t.Fatal("CLI expanded a valid Vault values document beyond the wire limit")
	}
	id := ids.NewID("ior")
	configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"id":%q,"done":true,"createdAt":"2026-11-28T00:00:00Z","modifiedAt":"2026-11-28T00:00:00Z",`+
			`"response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.ReadSecretValueResponse","values":{"KEY":%q}}}`, id, writeMarker)
	})
	var out, stderr bytes.Buffer
	if code := run(t.Context(), []string{"operation", "get", "--id", id}, &out, &stderr); code != 1 ||
		out.Len() != 0 || strings.Contains(stderr.String(), writeMarker) {
		t.Fatalf("operation get accepted a non-receipt type, exit %d", code)
	}
}

func TestVaultCLIMismatchedReceiptKeepsAttempt(t *testing.T) {
	for _, tc := range []struct{ name, before, after string }{
		{"key metadata", `"keys":["BLANK","VAR"]`, `"keys":["BLANK","` + writeMarker + `"]`},
		{"principal", "fixture-user", "different-user"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := protectedFixtureDir(t)
			source, intent := filepath.Join(dir, "values.json"), filepath.Join(dir, "intent.json")
			writeFixture(t, source, []byte(writeValues))
			const requestID = "fd88fefa-73bd-4759-a97f-e64a3b42a76c"
			body := strings.ReplaceAll(vaultCLIReceipt("secret", writeSecretID, "created", 1, ids.NewID("ior")), tc.before, tc.after)
			configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Request-Id", requestID)
				fmt.Fprint(w, body)
			})
			var out, stderr bytes.Buffer
			if code := run(t.Context(), []string{"secret", "create", "--env", writeVaultEnv, "--name", "example",
				"--values-file", source, "--intent-file", intent}, &out, &stderr); code != 10 || out.Len() != 0 ||
				strings.Contains(stderr.String(), writeMarker) {
				t.Fatalf("mismatched Vault receipt was accepted, exit %d", code)
			}
			journal, err := cliintent.Open(t.Context(), intent)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			record := journal.Record()
			if record.Receipt != nil || record.Attempt == nil || record.Attempt.RequestID != requestID {
				t.Fatal("ambiguous reply did not retain the attempt correlation")
			}
		})
	}
}

type vaultWriteCLIFixture struct {
	token, tokenPath string
	private          ed25519.PrivateKey
}

func configureVaultWriteCLI(t *testing.T, dir string, handler http.HandlerFunc) vaultWriteCLIFixture {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("XDG_STATE_HOME", dir)
	t.Setenv("IORI_PROFILE", "fixture")
	profiles := filepath.Join(dir, "iori", "profiles")
	if err := os.MkdirAll(profiles, 0700); err != nil {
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
	writeFixture(t, filepath.Join(profiles, "kaname.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	tokenPath := filepath.Join(dir, "token")
	token := signedFixture(t, private)
	writeFixture(t, tokenPath, []byte(token))
	t.Setenv("IORI_TOKEN_FILE", tokenPath)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("request did not use the original verified credential")
		}
		w.Header().Set("Content-Type", "application/json")
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	writeFixture(t, filepath.Join(profiles, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	config, err := json.Marshal(profile{
		APIURL: server.URL, CAFile: "ca.pem", Issuer: "https://kaname.invalid", Audience: "iori-fixture", PortalClientID: "fixture-cli",
		Keys: []ioricred.KeyConfig{{ID: "test-key", Algorithm: "EdDSA", PEMFile: "kaname.pem"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(profiles, "fixture.json"), config)
	return vaultWriteCLIFixture{token, tokenPath, private}
}

func vaultCLIReceipt(kind, item, result string, version int, opID string) string {
	registration, deletion := "registered", ""
	switch result {
	case "created":
		registration = "pending"
	case "deleted":
		deletion = `,"deletedAt":"2026-11-28T00:00:00Z"`
	}
	return fmt.Sprintf(`{"id":%q,"done":true,"description":"description-must-not-escape","createdAt":"2026-11-28T00:00:00Z","modifiedAt":"2026-11-28T00:00:00Z",`+
		`"createdBy":"fixture-user","principalId":"fixture-user","principalType":"user","response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.VaultItemMutationReceipt",`+
		`"committedAt":"2026-11-28T00:00:00Z","result":%q,"item":{"id":%q,"kind":%q,"name":"example","version":"%d","registration":%q,`+
		`"address":{"accountId":"account","projectId":"project","applicationId":%q,"environmentId":%q},"createdAt":"2026-11-28T00:00:00Z",`+
		`"updatedAt":"2026-11-28T00:00:00Z","keys":["BLANK","VAR"]%s}}}`,
		opID, result, item, kind, version, registration, writeVaultApp, writeVaultEnv, deletion)
}
