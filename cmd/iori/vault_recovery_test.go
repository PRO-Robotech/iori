// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/cliintent"
)

const vaultRecoveryRequestID = "00000000-0000-4000-8000-000000000027"

func vaultRecoveryContext(t *testing.T, budget time.Duration, pauses ...time.Duration) context.Context {
	return context.WithValue(t.Context(), vaultRecoveryPolicyKey{}, vaultRecoveryPolicy{budget: budget, pauses: pauses})
}

func sendVaultRecoveryError(w http.ResponseWriter, status, code int, reason string, retryable bool) {
	w.Header().Set("X-Request-Id", vaultRecoveryRequestID)
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"code":%d,"message":"synthetic request result","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":%q,"domain":"iori.kacho.cloud","metadata":{"nextAction":"retry_same_request","retryable":"%t"}}]}`,
		code, reason, retryable)
}

func adminVaultArgs(kind, action, valuesPath, intentPath string) (args []string, item, result string, version int) {
	item = writeSecretID
	if kind == "config" {
		item = writeConfigID
	}
	args = []string{kind, action, "--intent-file", intentPath}
	if action == "delete" {
		return append(args, "--"+kind, item, "--expected-version", "2"), item, "deleted", 2
	}
	args = append(args, "--values-file", valuesPath)
	if action == "create" {
		return append(args, "--env", writeVaultEnv, "--name", "example"), item, "created", 1
	}
	return append(args, "--"+kind, item, "--expected-version", "1"), item, "updated", 2
}

func TestAdminVaultRecoveryReusesOriginalWrite(t *testing.T) {
	for _, kind := range []string{"secret", "config"} {
		for _, scenario := range []struct {
			name, action string
			resume       bool
		}{
			{"create", "create", false},
			{"update", "update", false},
			{"delete", "delete", false},
			{"resume-delete", "delete", true},
		} {
			t.Run(kind+"/"+scenario.name, func(t *testing.T) {
				dir := protectedFixtureDir(t)
				intentPath, valuesPath := filepath.Join(dir, "vault.intent.json"), filepath.Join(dir, "values.json")
				if scenario.action != "delete" {
					writeFixture(t, valuesPath, []byte(writeValues))
				}
				args, item, outcome, version := adminVaultArgs(kind, scenario.action, valuesPath, intentPath)
				opID := ids.NewID("ior")
				var mu sync.Mutex
				var firstKey, firstMethod, firstPath string
				var firstBody []byte
				var attempts atomic.Int32
				configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					defer mu.Unlock()
					key := r.Header.Get("Idempotency-Key")
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error("could not read the synthetic Vault request")
					}
					if scenario.action == "delete" && (r.Method != http.MethodDelete ||
						r.URL.RequestURI() != "/iori/v1/"+kind+"s/"+item+"?expectedVersion=2" ||
						len(body) != 0 || r.Header.Get("Content-Type") != "") {
						t.Error("deletion did not use the exact item and expected version without a body")
					}
					raw, err := os.ReadFile(intentPath)
					var saved cliintent.Record
					if err != nil || json.Unmarshal(raw, &saved) != nil || saved.IdempotencyKey != key ||
						key == "" || saved.Method != r.Method || saved.Path != r.URL.RequestURI() ||
						saved.Receipt != nil || saved.Actor.SubjectID != "user:fixture-user" || bytes.Contains(raw, []byte(writeMarker)) {
						t.Error("the original authenticated intent must be durable before each request")
					}
					switch attempt := attempts.Add(1); attempt {
					case 1:
						firstMethod, firstPath, firstKey, firstBody = r.Method, r.URL.RequestURI(), key, body
						sendVaultRecoveryError(w, http.StatusServiceUnavailable, 14, "DEPENDENCY_UNAVAILABLE", true)
					case 2, 3:
						if firstMethod != r.Method || firstPath != r.URL.RequestURI() || firstKey != key ||
							!bytes.Equal(firstBody, body) || saved.Attempt == nil || saved.Attempt.RequestID != vaultRecoveryRequestID {
							t.Error("Vault recovery changed request parameters or lost an observed correlation")
						}
						if attempt == 2 {
							if scenario.action == "delete" {
								sendVaultRecoveryError(w, http.StatusServiceUnavailable, 14, "DEPENDENCY_UNAVAILABLE", true)
								return
							}
							w.Header().Set("Content-Length", "100")
							_, _ = io.WriteString(w, `{"id":`)
							return
						}
						fmt.Fprint(w, vaultCLIReceipt(kind, item, outcome, version, opID))
					default:
						t.Error("too many Vault attempts")
					}
				})
				var out, stderr bytes.Buffer
				if scenario.resume {
					if code := run(t.Context(), args, &out, &stderr); code != 10 || out.Len() != 0 || attempts.Load() != 1 {
						t.Fatalf("expected one pending deletion attempt, exit %d, attempts %d", code, attempts.Load())
					}
					stderr.Reset()
					args = []string{"resume", "--intent-file", intentPath}
				}
				code := run(vaultRecoveryContext(t, 40*time.Second, 0, 0), args, &out, &stderr)
				if code != 0 || attempts.Load() != 3 || strings.Count(out.String(), "\n") != 1 ||
					!strings.Contains(out.String(), opID) || strings.Count(stderr.String(), vaultRecoveryNotice) != 1 ||
					strings.Contains(out.String()+stderr.String(), writeMarker) {
					t.Fatalf("Vault recovery failed, exit %d, attempts %d", code, attempts.Load())
				}
				raw, err := os.ReadFile(intentPath)
				var saved cliintent.Record
				if err != nil || json.Unmarshal(raw, &saved) != nil || saved.Receipt == nil ||
					saved.Receipt.OperationID != opID || saved.Receipt.Vault == nil || saved.Receipt.Vault.ItemID != item ||
					saved.Receipt.Vault.Version != int64(version) || saved.Receipt.Vault.Target.EnvironmentID != writeVaultEnv {
					t.Fatal("Vault recovery did not persist the verified receipt")
				}
			})
		}
	}
}

func TestAdminVaultRecoveryStopsOnChangedInputOrActor(t *testing.T) {
	for _, scenario := range []string{"values", "intent", "actor", "revoked"} {
		t.Run(scenario, func(t *testing.T) {
			dir := protectedFixtureDir(t)
			intentPath, valuesPath := filepath.Join(dir, "vault.intent.json"), filepath.Join(dir, "values.json")
			writeFixture(t, valuesPath, []byte(writeValues))
			args, _, _, _ := adminVaultArgs("config", "update", valuesPath, intentPath)
			var attempts atomic.Int32
			var changeFile string
			var changeContent []byte
			fixture := configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, _ *http.Request) {
				if attempts.Add(1) > 1 {
					sendVaultRecoveryError(w, http.StatusForbidden, 7, "FORBIDDEN_ACTION", false)
					return
				}
				if changeFile != "" {
					if err := os.WriteFile(changeFile, changeContent, 0600); err != nil {
						t.Error("could not change the synthetic input")
					}
				}
				if scenario == "intent" {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				sendVaultRecoveryError(w, http.StatusServiceUnavailable, 14, "DEPENDENCY_UNAVAILABLE", true)
			})
			want, count := 2, int32(1)
			switch scenario {
			case "values":
				changeFile, changeContent = valuesPath, []byte(`{"BLANK":"","VAR":"fixture-modified-value"}`)
			case "intent":
				changeFile, changeContent = intentPath, []byte(`{"modified":true}`)
			case "actor":
				changeFile, changeContent = fixture.tokenPath, []byte(signedFixtureForUser(t, fixture.private, "other-user"))
				want = 3
			case "revoked":
				want, count = 4, 2
			}
			var out, stderr bytes.Buffer
			if code := run(vaultRecoveryContext(t, 40*time.Second, 0, 0), args, &out, &stderr); code != want ||
				attempts.Load() != count || out.Len() != 0 || strings.Contains(stderr.String(), writeMarker) {
				t.Fatalf("Vault recovery crossed a stopped write, exit %d, attempts %d", code, attempts.Load())
			}
		})
	}
}

func TestAdminVaultRecoveryScheduleFitsTheConsoleDeadline(t *testing.T) {
	// Include time spent on prior exchanges. The final delay must be reachable
	// before the client reserves a complete HTTP request for the next try.
	var elapsed time.Duration
	for i, pause := range adminVaultRecovery.pauses {
		elapsed += time.Second + pause
		if pause <= 0 || pause > 20*time.Second || elapsed+requestTimeout >= adminVaultRecovery.budget {
			t.Fatalf("retry %d cannot fit after %v with a full request in reserve", i+1, elapsed)
		}
	}
	if elapsed < 80*time.Second || len(adminVaultRecovery.pauses) > 6 {
		t.Fatalf("ACL reconciliation window or retry count changed: %v", adminVaultRecovery.pauses)
	}
}

func TestAdminVaultRecoveryRetryPolicyIsBounded(t *testing.T) {
	tests := []struct {
		name          string
		status, code  int
		reason, after string
		retryable     bool
		budget, pause time.Duration
		calls         int32
		message       string
	}{
		{"nonretryable-dependency", 503, 14, "DEPENDENCY_UNAVAILABLE", "", false, 40 * time.Second, 0, 1, "DEPENDENCY_UNAVAILABLE"},
		{"rate-limited", 429, 8, "RATE_LIMITED", "1", true, 40 * time.Second, 0, 1, "RATE_LIMITED"},
		{"conflict", 409, 10, "VAULT_VERSION_CONFLICT", "", true, 40 * time.Second, 0, 1, "VAULT_VERSION_CONFLICT"},
		{"invalid-success", 200, 0, "", "", true, 40 * time.Second, 0, 1, "invalid HTTP 200"},
		{"retry-after-does-not-fit", 503, 14, "DEPENDENCY_UNAVAILABLE", "60", true, 40 * time.Second, 0, 1, "remaining time"},
		{"call-does-not-fit-after-sleep", 503, 14, "DEPENDENCY_UNAVAILABLE", "", true, 20 * time.Second, 6 * time.Second, 1, "remaining time"},
		{"attempt-limit", 503, 14, "DEPENDENCY_UNAVAILABLE", "", true, 40 * time.Second, 0, 2, "attempt limit reached"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := protectedFixtureDir(t)
			intentPath, valuesPath := filepath.Join(dir, "vault.intent.json"), filepath.Join(dir, "values.json")
			writeFixture(t, valuesPath, []byte(writeValues))
			args, _, _, _ := adminVaultArgs("secret", "create", valuesPath, intentPath)
			var calls atomic.Int32
			configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				if test.after != "" {
					w.Header().Set("Retry-After", test.after)
				}
				if test.status == http.StatusOK {
					fmt.Fprint(w, `{"notAnOperation":"synthetic-untrusted"}`)
					return
				}
				sendVaultRecoveryError(w, test.status, test.code, test.reason, test.retryable)
			})
			var out, stderr bytes.Buffer
			start := time.Now()
			code := run(vaultRecoveryContext(t, test.budget, test.pause), args, &out, &stderr)
			if code == 0 || out.Len() != 0 || calls.Load() != test.calls ||
				!strings.Contains(stderr.String(), test.message) || strings.Contains(stderr.String(), "synthetic-untrusted") {
				t.Fatalf("Vault retry stopped incorrectly, exit %d, calls %d", code, calls.Load())
			}
			if (test.pause > 0 || test.after == "60") && (time.Since(start) >= 4*time.Second ||
				strings.Contains(stderr.String(), vaultRecoveryNotice)) {
				t.Fatal("Vault recovery waited for an attempt that cannot fit")
			}
		})
	}
}

func TestAdminVaultRecoveryRequiresAStoredMatchingReceipt(t *testing.T) {
	for _, test := range []struct{ action, before, after, message string }{
		{"create", writeVaultEnv, ids.NewHyphenID("ien"), "receipt differs from the saved intent"},
		{"delete", `"version":"2"`, `"version":"3"`, "receipt differs from the saved intent"},
		{"create", "", "", "receipt could not be durably saved"},
	} {
		t.Run(test.action+"/"+test.message, func(t *testing.T) {
			dir := protectedFixtureDir(t)
			intentPath, valuesPath := filepath.Join(dir, "vault.intent.json"), filepath.Join(dir, "values.json")
			if test.action == "create" {
				writeFixture(t, valuesPath, []byte(writeValues))
			}
			args, item, outcome, version := adminVaultArgs("secret", test.action, valuesPath, intentPath)
			opID := ids.NewID("ior")
			var requests atomic.Int32
			configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				receipt := vaultCLIReceipt("secret", item, outcome, version, opID)
				if test.before != "" {
					receipt = strings.Replace(receipt, test.before, test.after, 1)
				} else if err := os.WriteFile(intentPath, []byte(`{"modified":true}`), 0600); err != nil {
					t.Error("could not change the synthetic journal")
				}
				fmt.Fprint(w, receipt)
			})
			var out, stderr bytes.Buffer
			if code := run(vaultRecoveryContext(t, 40*time.Second, 0), args, &out, &stderr); code == 0 ||
				requests.Load() != 1 || out.Len() != 0 || !strings.Contains(stderr.String(), test.message) ||
				strings.Contains(stderr.String(), opID) || strings.Contains(stderr.String(), writeMarker) {
				t.Fatalf("Vault recovery printed an unverified receipt or retried, exit %d, requests %d", code, requests.Load())
			}
		})
	}
}
