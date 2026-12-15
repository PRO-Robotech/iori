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

func TestAssignmentCLIRecoversTheExactRequest(t *testing.T) {
	directory := protectedFixtureDir(t)
	intentPath := filepath.Join(directory, "assign.json")
	operationID := ids.NewID("ior")
	const controller = "sva-controller-a"
	const expectedBody = `{"controllerSubjectId":"sva-controller-a","expectedGeneration":"0"}`
	path := "/iori/v1/environments/" + reservationEnv + ":assignController"
	var posts, reads atomic.Int32
	var key atomic.Pointer[string]
	fixture := configureVaultWriteCLI(t, directory, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.RequestURI() == "/operations/"+operationID {
			result := assignmentOperation(operationID, "fixture-user")
			if reads.Add(1) > 1 {
				result = strings.Replace(result, reservationProject, "different-project", 1)
			}
			fmt.Fprint(w, result)
			return
		}
		if r.Method != http.MethodPost || r.URL.RequestURI() != path {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusNotFound)
			return
		}
		requestKey := r.Header.Get("Idempotency-Key")
		payload, err := io.ReadAll(r.Body)
		if err != nil || string(payload) != expectedBody {
			t.Errorf("assignment body = %q, error = %v", payload, err)
		}
		raw, err := os.ReadFile(intentPath)
		var record cliintent.Record
		if err != nil || json.Unmarshal(raw, &record) != nil || record.IdempotencyKey != requestKey ||
			record.Kind != cliintent.AssignController || record.Assignment == nil || record.Assignment.ControllerSubjectID != controller ||
			record.Actor.SubjectID != "user:fixture-user" || record.Path != path || record.Receipt != nil {
			t.Error("the exact assignment intent must be durable before transmission")
		}
		if posts.Add(1) == 1 {
			key.Store(&requestKey)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if original := key.Load(); original == nil || *original != requestKey {
			t.Error("resume used a different idempotency key")
		}
		fmt.Fprint(w, assignmentOperation(operationID, "fixture-user"))
	})

	args := []string{"env", "assign", "--env", reservationEnv, "--controller", controller, "--intent-file", intentPath}
	resumeArgs := []string{"resume", "--intent-file", intentPath}
	var out, diagnostic bytes.Buffer
	if code := run(t.Context(), args, &out, &diagnostic); code != 2 || posts.Load() != 0 {
		t.Fatalf("missing generation sent a request, exit %d", code)
	}
	if code := run(t.Context(), append(args, "--expected-generation", "0"), &out, &diagnostic); code != 10 || out.Len() != 0 || posts.Load() != 1 {
		t.Fatalf("first assignment exit %d after %d posts, stdout %s, stderr %s", code, posts.Load(), &out, &diagnostic)
	}
	writeFixture(t, fixture.tokenPath, []byte(signedFixtureForUser(t, fixture.private, "other-user")))
	if code := run(t.Context(), resumeArgs, &out, &diagnostic); code != 3 || posts.Load() != 1 || reads.Load() != 0 {
		t.Fatalf("different actor resumed the request, exit %d after %d posts and %d reads", code, posts.Load(), reads.Load())
	}
	writeFixture(t, fixture.tokenPath, []byte(fixture.token))
	for _, wantReads := range []int32{0, 1} {
		out.Reset()
		diagnostic.Reset()
		if code := run(t.Context(), resumeArgs, &out, &diagnostic); code != 0 || posts.Load() != 2 ||
			reads.Load() != wantReads || !strings.Contains(out.String(), operationID) || !strings.Contains(out.String(), `"generation":"1"`) {
			t.Fatalf("resume exit %d after %d posts and %d reads, stdout %s, stderr %s", code, posts.Load(), reads.Load(), &out, &diagnostic)
		}
	}
	out.Reset()
	if code := run(t.Context(), resumeArgs, &out, &diagnostic); code != 1 || out.Len() != 0 || posts.Load() != 2 {
		t.Fatalf("resume accepted a changed canonical Project, exit %d, stdout %s", code, &out)
	}
	raw, err := os.ReadFile(intentPath)
	if err != nil || bytes.Contains(raw, []byte(fixture.token)) {
		t.Fatal("the journal must preserve the receipt without credentials")
	}
}

func assignmentOperation(operationID, principal string) string {
	const at = "2026-11-28T00:00:00Z"
	return fmt.Sprintf(`{"id":%q,"done":true,"createdAt":%q,"modifiedAt":%q,"createdBy":%q,"principalType":"user","principalId":%q,"response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.AssignmentReceipt","address":{"accountId":"account","projectId":%q,"applicationId":%q,"environmentId":%q},"committedAt":%q,"generation":"1","result":"requested"}}`,
		operationID, at, at, principal, principal, reservationProject, reservationApp, reservationEnv, at)
}
