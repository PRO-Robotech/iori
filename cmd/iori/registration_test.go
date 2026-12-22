// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/cliintent"
)

const (
	reservationProject = "project.canonical"
	reservationApp     = "iap-0123456789abcdefg"
	reservationEnv     = "ien-0123456789abcdefg"
)

func TestCreateHelpAndInvalidArguments(t *testing.T) {
	for _, tc := range []struct{ line, usage string }{
		{"create --help", "create app --name"},
		{"help create", "create env --app"},
		{"create app -h", "create app --name"},
		{"help create app", "create app --project"},
		{"create env --help", "create env --app"},
	} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields(tc.line), &out, &diag); code != 0 ||
			diag.Len() != 0 || !strings.Contains(out.String(), "iori "+tc.usage) {
			t.Errorf("%q exited %d, stdout %q, stderr %q", tc.line, code, &out, &diag)
		}
	}
	for _, line := range []string{
		"create role hidden-value", "create project --name hidden-value",
		"create app --project project/ --name hidden-value",
		"create env --app app/ --name hidden-value",
		"create env --app app/" + reservationApp + " --confirm-grant hidden-value",
		"create app --name api --env-name staging --confirm-grant hidden-value",
		"create app --project " + reservationProject + " --plan",
	} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields(line), &out, &diag); code != 2 ||
			out.Len() != 0 || diag.Len() == 0 || strings.Contains(diag.String(), "hidden-value") {
			t.Errorf("%q exited %d, stdout %q, stderr %q", line, code, &out, &diag)
		}
	}
}

func TestRegistrationCLIReservesAndResumes(t *testing.T) {
	for _, tc := range []struct {
		kind, path, body string
		args             []string
	}{
		{
			"app", "/iori/v1/applications", `{"initialEnvironmentName":"prod","name":"web","projectId":"` + reservationProject + `"}`,
			[]string{"app", "create", "--project", reservationProject, "--name", "web", "--env-name", "prod"},
		},
		{
			"env", "/iori/v1/environments", `{"applicationId":"` + reservationApp + `","name":"staging"}`,
			[]string{"env", "create", "--app", reservationApp, "--name", "staging"},
		},
		{
			"app", "/iori/v1/applications", `{"projectId":"` + reservationProject + `"}`,
			[]string{"app", "create", "--project", reservationProject},
		},
		{
			"app", "/iori/v1/applications", `{"initialEnvironmentName":"prod","name":"web","projectId":"` + reservationProject + `"}`,
			[]string{"create", "app", "--project", "project/" + reservationProject, "--name", "web", "--env-name", "prod"},
		},
		{
			"env", "/iori/v1/environments", `{"applicationId":"` + reservationApp + `","name":"staging"}`,
			[]string{"create", "env", "--app", "app/" + reservationApp, "--name", "staging"},
		},
	} {
		t.Run(strings.Join(tc.args, "_"), func(t *testing.T) {
			dir := protectedFixtureDir(t)
			intentPath := filepath.Join(dir, "reserve.json")
			operationID := ids.NewID("ior")
			var posts, reads atomic.Int32
			var announced atomic.Bool
			var firstKey atomic.Pointer[string]
			fixture := configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.RequestURI() == "/operations/"+operationID {
					receipt := reservationOperation(tc.kind, operationID, reservationProject, reservationApp, "fixture-user")
					if reads.Add(1) > 1 {
						receipt = strings.Replace(receipt, reservationEnv, "ien-0123456789abcdefh", 1)
					}
					fmt.Fprint(w, receipt)
					return
				}
				if r.Method != http.MethodPost || r.URL.RequestURI() != tc.path {
					t.Errorf("unexpected %s %s", r.Method, r.URL.RequestURI())
					w.WriteHeader(http.StatusNotFound)
					return
				}
				request := posts.Add(1)
				key := r.Header.Get("Idempotency-Key")
				payload, err := io.ReadAll(r.Body)
				if err != nil || !announced.Load() || string(payload) != tc.body || len(key) < 16 {
					t.Error("request differs from the journaled reservation")
				}
				raw, err := os.ReadFile(intentPath)
				var record cliintent.Record
				if err != nil || json.Unmarshal(raw, &record) != nil || record.IdempotencyKey != key ||
					record.Actor.SubjectID != "user:fixture-user" || record.Path != tc.path || record.Receipt != nil {
					t.Error("the reservation journal must exist before transmission")
				}
				if request == 1 {
					firstKey.Store(&key)
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				if previous := firstKey.Load(); previous == nil || key != *previous {
					t.Error("resume changed the original idempotency key")
				}
				fmt.Fprint(w, reservationOperation(tc.kind, operationID, reservationProject, reservationApp, "fixture-user"))
			})
			args := append(tc.args, "--intent-file", intentPath)
			var out bytes.Buffer
			diagnostic := &intentLog{path: intentPath, seen: &announced}
			if code := run(t.Context(), args, &out, diagnostic); code != 10 || out.Len() != 0 || posts.Load() != 1 {
				t.Fatalf("first reserve exit %d after %d posts, %s", code, posts.Load(), diagnostic.String())
			}
			resumeArgs := []string{"resume", "--intent-file", intentPath}
			writeFixture(t, fixture.tokenPath, []byte(signedFixtureForUser(t, fixture.private, "other-user")))
			var denied bytes.Buffer
			if code := run(t.Context(), resumeArgs, &out, &denied); code != 3 || posts.Load() != 1 || reads.Load() != 0 || out.Len() != 0 {
				t.Fatalf("alternate actor resumed the reservation, exit %d, stderr %s", code, &denied)
			}
			writeFixture(t, fixture.tokenPath, []byte(fixture.token))
			for _, outcome := range []struct{ posts, reads int32 }{{2, 0}, {2, 1}} {
				out.Reset()
				var stderr bytes.Buffer
				code := run(t.Context(), resumeArgs, &out, &stderr)
				if code != 0 || posts.Load() != outcome.posts || reads.Load() != outcome.reads ||
					!strings.Contains(out.String(), `"operation":`) || !strings.Contains(out.String(), operationID) ||
					!strings.Contains(out.String(), reservationApp) || !strings.Contains(out.String(), reservationEnv) {
					t.Fatalf("resume exit %d after %d posts and %d reads, stdout %s, stderr %s", code, posts.Load(), reads.Load(), &out, &stderr)
				}
			}
			out.Reset()
			var changed bytes.Buffer
			if code := run(t.Context(), resumeArgs, &out, &changed); code != 1 || posts.Load() != 2 || reads.Load() != 2 || out.Len() != 0 {
				t.Fatalf("changed address was accepted, exit %d, stdout %s, stderr %s", code, &out, &changed)
			}
			raw, err := os.ReadFile(intentPath)
			if err != nil || !bytes.Contains(raw, []byte(operationID)) || bytes.Contains(raw, []byte(fixture.token)) {
				t.Fatal("the journal did not retain the result safely")
			}
		})
	}
}

func TestRegistrationCLIRecoversAfterReceiptSaveFailure(t *testing.T) {
	dir := protectedFixtureDir(t)
	intentPath := filepath.Join(dir, "reserve.json")
	operationID := ids.NewID("ior")
	receipt := reservationOperation("app", operationID, reservationProject, reservationApp, "fixture-user")
	const reservationPath = "/iori/v1/applications"
	const body = `{"initialEnvironmentName":"prod","name":"web","projectId":"` + reservationProject + `"}`
	var posts, reads atomic.Int32
	var originalKey atomic.Pointer[string]
	configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("Idempotency-Key")
		switch {
		case r.Method == http.MethodPost && r.URL.RequestURI() == reservationPath:
			payload, err := io.ReadAll(r.Body)
			if err != nil || string(payload) != body || len(key) < 16 {
				t.Error("reservation request differs from the original payload")
			}
			if posts.Add(1) == 1 {
				originalKey.Store(&key)
				raw, err := os.ReadFile(intentPath)
				// Change the journal bytes while keeping the original intent valid for reopening.
				if err != nil || os.WriteFile(intentPath, append(raw, ' '), 0600) != nil {
					t.Error("could not change the published intent before the successful response")
				}
			} else if original := originalKey.Load(); original == nil || key != *original {
				t.Error("reservation replay changed the idempotency key")
			}
		case r.Method == http.MethodGet && r.URL.RequestURI() == "/operations/"+operationID:
			reads.Add(1)
			if key != "" {
				t.Error("operation lookup used a mutation key")
			}
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprint(w, receipt)
	})
	execute := func(expected int, expectedPosts, expectedReads int32, args ...string) cliintent.Record {
		t.Helper()
		var out, stderr bytes.Buffer
		code := run(t.Context(), args, &out, &stderr)
		var envelope struct {
			Operation struct {
				ID   string
				Done bool
			}
		}
		if code != expected || posts.Load() != expectedPosts || reads.Load() != expectedReads ||
			json.Unmarshal(out.Bytes(), &envelope) != nil || envelope.Operation.ID != operationID || !envelope.Operation.Done {
			t.Fatalf("exit %d after %d POSTs and %d GETs, stdout %s, stderr %s", code, posts.Load(), reads.Load(), &out, &stderr)
		}
		if expected != 0 && !strings.Contains(stderr.String(), cliintent.ErrStorage.Error()) {
			t.Fatalf("expected a durable receipt error, got %s", &stderr)
		}
		raw, err := os.ReadFile(intentPath)
		var record cliintent.Record
		original := originalKey.Load()
		if err != nil || json.Unmarshal(raw, &record) != nil || original == nil || record.IdempotencyKey != *original {
			t.Fatal("could not read the original reservation intent")
		}
		return record
	}
	record := execute(1, 1, 0, "app", "create", "--project", reservationProject, "--name", "web", "--env-name", "prod", "--intent-file", intentPath)
	if record.Receipt != nil {
		t.Fatal("the failed save produced a receipt on disk")
	}
	record = execute(0, 2, 0, "resume", "--intent-file", intentPath)
	if record.Receipt == nil || record.Receipt.OperationID != operationID {
		t.Fatal("the exact replay did not save the original receipt")
	}
	execute(0, 2, 1, "resume", "--intent-file", intentPath)
}

func TestRegistrationCLIRejectsMismatchedReceipt(t *testing.T) {
	for _, tc := range []struct {
		name, project, app, principal string
	}{
		{"project", "project.other", reservationApp, "fixture-user"},
		{"application", reservationProject, "iap-0123456789abcdefh", "fixture-user"},
		{"actor", reservationProject, reservationApp, "other-user"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := protectedFixtureDir(t)
			intentPath := filepath.Join(dir, "reserve.json")
			kind, parentFlag, parent := "app", "--project", reservationProject
			if tc.name == "application" {
				kind, parentFlag, parent = "env", "--app", reservationApp
			}
			operationID := ids.NewID("ior")
			configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, reservationOperation(kind, operationID, tc.project, tc.app, tc.principal))
			})
			var out, stderr bytes.Buffer
			code := run(t.Context(), []string{kind, "create", parentFlag, parent, "--intent-file", intentPath}, &out, &stderr)
			if code != 10 || out.Len() != 0 {
				t.Fatalf("mismatched reservation returned exit %d, stdout %s, stderr %s", code, &out, &stderr)
			}
			raw, err := os.ReadFile(intentPath)
			if err != nil || bytes.Contains(raw, []byte(operationID)) {
				t.Fatal("mismatched result was retained as a receipt")
			}
		})
	}
}

func reservationOperation(kind, operationID, project, app, principal string) string {
	const at = "2026-11-28T00:00:00Z"
	application := fmt.Sprintf(`{"accountId":"account","projectId":%q,"applicationId":%q}`, project, app)
	env := application[:len(application)-1] + `,"environmentId":"` + reservationEnv + `"}`
	receipt := fmt.Sprintf(`"@type":"type.googleapis.com/kacho.cloud.iori.v1.ApplicationReservationReceipt","application":%s,"initialEnvironment":%s`, application, env)
	if kind == "env" {
		receipt = fmt.Sprintf(`"@type":"type.googleapis.com/kacho.cloud.iori.v1.EnvironmentReservationReceipt","environment":%s`, env)
	}
	return fmt.Sprintf(`{"id":%q,"done":true,"createdAt":%q,"modifiedAt":%q,"createdBy":%q,"principalType":"user","principalId":%q,"response":{"committedAt":%q,%s}}`,
		operationID, at, at, principal, principal, at, receipt)
}
