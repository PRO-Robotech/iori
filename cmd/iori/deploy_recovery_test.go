// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/replaceoperation"
)

const (
	updateBase = 7
	updateSpec = `{"schemaVersion":"1","components":[{"componentId":"web","kind":"web"}]}`
)

func TestApplyUpdateResumesAfterLostResponse(t *testing.T) {
	for _, tc := range []struct {
		name      string
		attached  bool
		current   int32
		retryExit int
	}{
		{"committed in admin", true, updateBase + 1, 6},
		{"original base in local CLI", false, updateBase, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := protectedFixtureDir(t)
			specPath := filepath.Join(dir, "notes-update.json")
			intentPath := filepath.Join(dir, "notes-update.intent.json")
			writeFixture(t, specPath, []byte(updateSpec))
			var current, writes, operationReads, statusReads atomic.Int32
			current.Store(updateBase)
			var mu sync.Mutex
			var originalKey string
			var originalBody []byte
			var opID string
			address := promotionTestAddress(getTestEnv)
			writeReceipt := func(w io.Writer) {
				fmt.Fprintf(w, `{"id":%q,"done":true,"createdAt":%q,"modifiedAt":%q,
					"response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.ReplaceSpecReceipt",
					"committedAt":%q,"address":%s,"revision":"8","result":"saved"}}`, opID, describeTestTime,
					describeTestTime, describeTestTime, address)
			}
			fixture := configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch r.Method + " " + r.URL.RequestURI() {
				case "GET " + describeTestPath:
					fmt.Fprint(w, applyUpdateEnvironment(current.Load()))
				case "POST " + describeTestPath + ":replaceSpec":
					body, err := io.ReadAll(r.Body)
					key := r.Header.Get("Idempotency-Key")
					if err != nil || key == "" || !bytes.Contains(body, []byte("private-update-base-7")) {
						t.Error("write did not carry its key and original precondition")
					}
					if writes.Add(1) == 1 {
						originalKey, originalBody = key, body
						opID = replaceoperation.ID(getTestEnv, "user:fixture-user", "account", key)
						current.Store(tc.current)
						connection, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						_ = connection.Close()
						return
					}
					if key != originalKey || !bytes.Equal(body, originalBody) {
						t.Error("recovery changed the idempotency key or request body")
					}
					current.Store(updateBase + 1)
					writeReceipt(w)
				case "GET /operations/" + opID:
					operationReads.Add(1)
					if r.Header.Get("Idempotency-Key") != "" {
						t.Error("operation lookup carried a write key")
					}
					if current.Load() != updateBase+1 {
						t.Error("operation looked up before the write was committed")
					}
					writeReceipt(w)
				case "GET " + describeTestPath + "/status?revision=8":
					statusReads.Add(1)
					fmt.Fprint(w, workloadStateStatusFixture(address, 8, "ready", describeTestDigest))
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
					w.WriteHeader(http.StatusBadRequest)
				}
			})
			ctx := context.WithValue(t.Context(), reservationGuidanceKey{}, true)
			execute := run
			shownIntent, prefix, profile := intentPath, "iori ", " --profile fixture"
			if tc.attached {
				profiles := filepath.Join(dir, "iori", "profiles")
				if err := os.Rename(filepath.Join(profiles, "fixture.json"), filepath.Join(profiles, "default.json")); err != nil {
					t.Fatal(err)
				}
				t.Setenv("IORI_PROFILE", "default")
				t.Chdir(dir)
				ctx = context.WithValue(ctx, adminTunnelWorkspaceKey{}, dir)
				execute = runAttachedAdminCommand
				shownIntent, prefix, profile = filepath.Base(intentPath), "", ""
			}
			wantResume := prefix + "resume --intent-file " + shownIntent + " --wait" + profile
			apply := []string{"apply", "env/" + getTestEnv, "-f", specPath, "--if-revision", "7", "--wait", "--intent-file", shownIntent}
			resume := []string{"resume", "--intent-file", shownIntent, "--wait"}
			if !tc.attached {
				t.Setenv("IORI_PROFILE", "unused")
				apply = append(apply, "--profile", "fixture")
				resume = append(resume, "--profile", "fixture")
			}
			var out, diag bytes.Buffer
			if code := execute(ctx, apply, &out, &diag); code != 10 || out.Len() != 0 ||
				!strings.Contains(diag.String(), wantResume) || writes.Load() != 1 {
				t.Fatalf("first apply exit %d, stdout %q, stderr %q", code, &out, &diag)
			}
			mu.Lock()
			candidate, savedKey := opID, originalKey
			mu.Unlock()
			lookupCommand := "  " + prefix + "operation get --id " + candidate + profile + "\n"
			if !strings.Contains(diag.String(), lookupCommand) {
				t.Fatalf("first apply did not give the candidate lookup command, stderr %q", &diag)
			}
			diag.Reset()
			if code := execute(ctx, apply, &out, &diag); code != tc.retryExit || out.Len() != 0 ||
				!strings.Contains(diag.String(), wantResume) || writes.Load() != 1 {
				t.Fatalf("repeated apply exit %d, stdout %q, stderr %q", code, &out, &diag)
			}
			for _, value := range []string{fixture.token, savedKey, "private-update-base-7"} {
				if strings.Contains(diag.String(), value) {
					t.Error("recovery hint disclosed private request data")
				}
			}
			writeFixture(t, specPath, []byte(strings.Replace(updateSpec, "web", "other", 1)))
			diag.Reset()
			if code := execute(ctx, apply, &out, &diag); code != tc.retryExit || out.Len() != 0 ||
				strings.Contains(diag.String(), "resume --intent-file") || writes.Load() != 1 {
				t.Fatalf("mismatched declaration yielded exit %d, stdout %q, stderr %q", code, &out, &diag)
			}
			writeFixture(t, specPath, []byte(updateSpec))

			if tc.attached {
				freshDir := protectedFixtureDir(t)
				fresh := context.WithValue(ctx, adminTunnelWorkspaceKey{}, freshDir)
				t.Chdir(freshDir)
				diag.Reset()
				if code := execute(fresh, []string{"operation", "get", "--id", candidate}, &out, &diag); code != 0 ||
					!strings.Contains(out.String(), candidate) || !strings.Contains(out.String(), `"revision":"8"`) ||
					writes.Load() != 1 || operationReads.Load() != 1 {
					t.Fatalf("fresh console lookup exit %d, stdout %q, stderr %q", code, &out, &diag)
				}
				t.Chdir(dir)
			}
			statusCommand := "  " + prefix + "status --env " + getTestEnv + " --revision 8" + profile + "\n"
			out.Reset()
			diag.Reset()
			if code := execute(ctx, resume, &out, &diag); code != 0 || writes.Load() != 2 || statusReads.Load() != 1 ||
				!strings.Contains(out.String(), candidate) || !strings.Contains(out.String(), `"result":"ready"`) ||
				!strings.Contains(diag.String(), lookupCommand+statusCommand) {
				t.Fatalf("resume exit %d, stdout %q, stderr %q", code, &out, &diag)
			}
		})
	}
}

func TestApplyUpdateConflictsOnlyShowSafeRecovery(t *testing.T) {
	revisionHint := "iori spec export env/" + getTestEnv + " --profile fixture"
	assignmentHint := "iori get assignment --env env/" + getTestEnv + " --profile fixture"
	operationHint := "iori operation get --id IOR_ID --profile fixture"
	for _, tc := range []struct {
		reason string
		hint   string
	}{
		{"SPEC_CONFLICT", revisionHint},
		{"ASSIGNMENT_CONFLICT", assignmentHint},
		{"IDEMPOTENCY_CONFLICT", operationHint},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			dir := protectedFixtureDir(t)
			specPath := filepath.Join(dir, "notes-update.json")
			intentPath := filepath.Join(dir, "notes-update.intent.json")
			writeFixture(t, specPath, []byte(updateSpec))
			var current, writes atomic.Int32
			current.Store(updateBase)
			configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.RequestURI() {
				case "GET " + describeTestPath:
					fmt.Fprint(w, applyUpdateEnvironment(current.Load()))
				case "POST " + describeTestPath + ":replaceSpec":
					writes.Add(1)
					w.WriteHeader(http.StatusConflict)
					fmt.Fprintf(w, `{"code":10,"message":"a competing write won","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo",
				"reason":%q,"domain":"iori.kacho.cloud"}]}`, tc.reason)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
					w.WriteHeader(http.StatusBadRequest)
				}
			})
			args := []string{"apply", "env/" + getTestEnv, "-f", specPath, "--if-revision", "7", "--wait", "--intent-file", intentPath}
			check := func(wantCode int, wantHint string, args []string) {
				t.Helper()
				var out, diag bytes.Buffer
				code := run(t.Context(), args, &out, &diag)
				if code != wantCode || out.Len() != 0 || !strings.Contains(diag.String(), wantHint) {
					t.Fatalf("exit %d, expected %d with %q, stdout %q, stderr %q", code, wantCode, wantHint, &out, &diag)
				}
				for _, hint := range []string{revisionHint, assignmentHint, operationHint, "resume --intent-file"} {
					if hint != wantHint && strings.Contains(diag.String(), hint) {
						t.Fatalf("unsafe guidance %q for %s, stderr %q", hint, tc.reason, &diag)
					}
				}
			}
			current.Store(updateBase + 1)
			check(6, revisionHint, args)
			current.Store(updateBase)
			check(6, tc.hint, args)
			check(6, tc.hint, []string{"resume", "--intent-file", intentPath, "--wait"})
			check(2, tc.hint, args)
			current.Store(updateBase + 1)
			check(6, tc.hint, args)
			if tc.reason == "SPEC_CONFLICT" {
				raw, err := os.ReadFile(intentPath)
				if err != nil {
					t.Fatal(err)
				}
				writeFixture(t, intentPath, bytes.ReplaceAll(raw, []byte("SPEC_CONFLICT"), []byte("FUTURE_CONFLICT")))
				check(6, "Iori could not verify the saved intent", args)
				current.Store(updateBase)
				check(2, "Iori could not verify the saved intent", args)
			}
			if writes.Load() != 1 {
				t.Fatalf("conflict checks sent %d writes, expected one original attempt", writes.Load())
			}
		})
	}
}

func applyUpdateEnvironment(revision int32) string {
	original := describeTestEnvironment("present", "notes")
	return strings.NewReplacer(
		`"revision":"`+describeTestRevision+`"`, fmt.Sprintf(`"revision":"%d"`, revision),
		"private-write-precondition", fmt.Sprintf("private-update-base-%d", revision),
	).Replace(original)
}
