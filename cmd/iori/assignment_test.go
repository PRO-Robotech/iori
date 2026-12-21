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
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func TestAssignmentCLIRecoversTheExactRequest(t *testing.T) {
	t.Run("without-revision", func(t *testing.T) { testAssignmentCLIRecovery(t, false) })
	t.Run("with-revision", func(t *testing.T) { testAssignmentCLIRecovery(t, true) })
}

func TestAssignmentCLIRejectsInvalidRevision(t *testing.T) {
	for _, raw := range []string{"", "0", "-1", "01", "+1", "1.0", "9223372036854775808"} {
		_, err := parseCommand([]string{"env", "assign", "--env", reservationEnv, "--controller", "sva-controller-a",
			"--expected-generation", "0", "--expected-spec-revision=" + raw})
		if err == nil || !strings.Contains(err.Error(), "positive Iori specification revision") {
			t.Fatalf("revision %q produced %v", raw, err)
		}
	}
}

func testAssignmentCLIRecovery(t *testing.T, pinned bool) {
	t.Helper()
	directory := protectedFixtureDir(t)
	intentPath := filepath.Join(directory, "assign.json")
	operationID := ids.NewID("ior")
	const controller = "sva-controller-a"
	var expectedRevision int64
	expectedBody := `{"controllerSubjectId":"sva-controller-a","expectedGeneration":"0"}`
	if pinned {
		expectedRevision = 1
		expectedBody = `{"controllerSubjectId":"sva-controller-a","expectedGeneration":"0","expectedSpecRevision":"1"}`
	}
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
			record.Assignment.ExpectedSpecRevision != expectedRevision ||
			record.Actor.SubjectID != "user:fixture-user" || record.Path != path || record.Receipt != nil {
			t.Error("the exact assignment intent must be durable before transmission")
		}
		if posts.Add(1) == 1 {
			key.Store(&requestKey)
			w.Header().Set("X-Request-Id", "00000000-0000-4000-8000-000000000027")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if original := key.Load(); original == nil || *original != requestKey {
			t.Error("resume used a different idempotency key")
		}
		fmt.Fprint(w, assignmentOperation(operationID, "fixture-user"))
	})

	args := []string{"env", "assign", "--env", "env/" + reservationEnv, "--controller", controller, "--intent-file", intentPath}
	if pinned {
		args = append(args, "--expected-spec-revision", "1")
	}
	resumeArgs := []string{"resume", "--intent-file", intentPath}
	var out, diagnostic bytes.Buffer
	if code := run(t.Context(), args, &out, &diagnostic); code != 2 || posts.Load() != 0 {
		t.Fatalf("missing generation sent a request, exit %d", code)
	}
	diagnostic.Reset()
	if code := run(t.Context(), append(args, "--expected-generation", "0"), &out, &diagnostic); code != 10 || out.Len() != 0 || posts.Load() != 1 {
		t.Fatalf("first assignment exit %d after %d posts, stdout %s, stderr %s", code, posts.Load(), &out, &diagnostic)
	}
	for _, expected := range []string{"Iori assignment response http=503 phase=response retry=true",
		"Iori request ID 00000000-0000-4000-8000-000000000027"} {
		if !strings.Contains(diagnostic.String(), expected) {
			t.Fatalf("missing safe assignment diagnostic %q", expected)
		}
	}
	raw, err := os.ReadFile(intentPath)
	var unconfirmed cliintent.Record
	if err != nil || json.Unmarshal(raw, &unconfirmed) != nil || unconfirmed.Attempt == nil ||
		unconfirmed.Attempt.RequestID != "00000000-0000-4000-8000-000000000027" || unconfirmed.Receipt != nil {
		t.Fatal("the journal must distinguish an unconfirmed response from a receipt")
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
	raw, err = os.ReadFile(intentPath)
	if err != nil || bytes.Contains(raw, []byte(fixture.token)) {
		t.Fatal("the journal must preserve the receipt without credentials")
	}
}

func TestAssignmentMalformedSuccessIsNotAnAutomaticReplay(t *testing.T) {
	directory := protectedFixtureDir(t)
	configureVaultWriteCLI(t, directory, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"unexpected":"private untrusted response"}`)
	})
	args := []string{"env", "assign", "--env", reservationEnv, "--controller", "sva-controller-a",
		"--intent-file", filepath.Join(directory, "assign.json"), "--expected-generation", "0"}
	var out, diagnostic bytes.Buffer
	code := run(t.Context(), args, &out, &diagnostic)
	got := diagnostic.String()
	if code != 10 || out.Len() != 0 || !strings.Contains(got, "Iori assignment response http=200 phase=response retry=false") ||
		strings.Contains(got, "private untrusted response") {
		t.Fatal("malformed success must be a sanitized, nonautomatic outcome")
	}
}

func TestAssignmentDoesNotPublishSuccessWhenReceiptCannotBeSaved(t *testing.T) {
	directory := protectedFixtureDir(t)
	intentPath := filepath.Join(directory, "assign.json")
	configureVaultWriteCLI(t, directory, func(w http.ResponseWriter, _ *http.Request) {
		// Replace the initial bytes to exercise the journal's compare-before-save.
		if err := os.WriteFile(intentPath, []byte("different local data"), 0600); err != nil {
			t.Error(err)
		}
		fmt.Fprint(w, assignmentOperation(ids.NewID("ior"), "fixture-user"))
	})
	args := []string{"env", "assign", "--env", reservationEnv, "--controller", "sva-controller-a",
		"--intent-file", intentPath, "--expected-generation", "0"}
	var out, diagnostic bytes.Buffer
	if code := run(t.Context(), args, &out, &diagnostic); code == 0 || out.Len() != 0 ||
		!strings.Contains(diagnostic.String(), "Iori assignment response http=200 phase=journal retry=false") {
		t.Fatal("a failed local receipt save must leave stdout empty and stop automatic replay")
	}
}

func TestAssignmentResponseDiagnosticsAreFailClosed(t *testing.T) {
	for _, tc := range []struct {
		status  int
		failure ioriclient.ResponseFailure
		want    bool
	}{
		{0, ioriclient.ResponseTransportFailure, true},
		{200, ioriclient.ResponseBodyFailure, true},
		{200, "", false},
		{401, ioriclient.ResponseBodyFailure, false},
		{403, "", false},
		{409, "", false},
		{429, "", false},
		{500, "", false},
		{503, "", true},
	} {
		var diagnostic bytes.Buffer
		reportAssignmentResponse(&diagnostic, ioriclient.ResponseMeta{HTTPStatus: tc.status, Failure: tc.failure}, ioriclient.ErrAmbiguous)
		if !strings.HasSuffix(diagnostic.String(), fmt.Sprintf("retry=%t\n", tc.want)) {
			t.Errorf("HTTP %d phase %s retry = %s", tc.status, tc.failure, diagnostic.String())
		}
	}
}

func assignmentOperation(operationID, principal string) string {
	const at = "2026-11-28T00:00:00Z"
	return fmt.Sprintf(`{"id":%q,"done":true,"createdAt":%q,"modifiedAt":%q,"createdBy":%q,"principalType":"user","principalId":%q,"response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.AssignmentReceipt","address":{"accountId":"account","projectId":%q,"applicationId":%q,"environmentId":%q},"committedAt":%q,"generation":"1","result":"requested"}}`,
		operationID, at, at, principal, principal, reservationProject, reservationApp, reservationEnv, at)
}
