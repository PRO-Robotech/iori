// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/wirejson"
)

const (
	revisionTestEnvFlag = " --env " + getTestEnv
	revisionTestPath    = "/iori/v1/environments/" + getTestEnv + "/specRevisions"
	revisionTestDigest  = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	revisionTestTime    = "2026-11-28T00:00:00Z"
	revisionTestCursor  = "v1.private.revision-cursor"
	revisionTestQuery   = "https://private.invalid/app?token=private-value"
)

func TestGetRevisionSyntaxDoesNotEchoInvalidArguments(t *testing.T) {
	t.Setenv("IORI_PROFILE", "default")
	for _, args := range []string{
		"get revisions", "get revisions 1" + revisionTestEnvFlag, "get revisions/1" + revisionTestEnvFlag,
		"get revision" + revisionTestEnvFlag, "get revision/1", "get revision 0" + revisionTestEnvFlag,
		"get revision -1" + revisionTestEnvFlag, "get revision +1" + revisionTestEnvFlag, "get revision/01" + revisionTestEnvFlag,
		"get revision 9223372036854775808" + revisionTestEnvFlag, "get revision/1/private" + revisionTestEnvFlag,
		"get revision" + revisionTestEnvFlag + " --page-size 0 1", "get revisions" + revisionTestEnvFlag + " --page-token=private",
		"get revisions --env private", "get revisions" + revisionTestEnvFlag + revisionTestEnvFlag,
		"get revisions" + revisionTestEnvFlag + " --app " + getTestApp,
		"get revision 1" + revisionTestEnvFlag + " --project " + getTestProject,
	} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields(args), &out, &diag); code != 2 || out.Len() != 0 || diag.Len() == 0 || strings.Contains(diag.String(), "private") {
			t.Errorf("invalid revision command exited %d, stdout %q, stderr %q", code, &out, &diag)
		}
	}

	for _, inside := range []bool{false, true} {
		var out, diag bytes.Buffer
		args := []string{"get", "revision", "--help"}
		code := 0
		if inside {
			code = runAttachedAdminCommand(t.Context(), args, &out, &diag)
		} else {
			code = run(t.Context(), args, &out, &diag)
		}
		prefix := "iori "
		if inside {
			prefix = ""
		}
		if code != 0 || diag.Len() != 0 || !strings.Contains(out.String(), "\n  "+prefix+"get revisions --env ENV_ID\n") ||
			!strings.Contains(out.String(), "\n  "+prefix+"get revision N --env ENV_ID\n") ||
			!strings.Contains(out.String(), "revision/N with the same --env") {
			t.Errorf("revision help (console %t) exited %d, stdout %q, stderr %q", inside, code, &out, &diag)
		}
	}
}

func revisionTestSummary(number int64) string {
	return fmt.Sprintf(`{"revision":"%d","createdAt":%q,"specDigest":%q}`, number, revisionTestTime, revisionTestDigest)
}

func revisionTestPage(next string, numbers ...int64) string {
	entries := make([]string, 0, len(numbers))
	for _, number := range numbers {
		entries = append(entries, revisionTestSummary(number))
	}
	body := `{"specRevisions":[` + strings.Join(entries, ",") + "]"
	if next != "" {
		body += `,"nextPageToken":` + strconv.Quote(next)
	}
	return body + "}"
}

func revisionTestSnapshot(number int64) string {
	return strings.TrimSuffix(revisionTestSummary(number), "}") +
		`,"normalizationVersion":"1","spec":{"schemaVersion":"1","components":[{"componentId":"private-component","image":` +
		strconv.Quote(revisionTestQuery) +
		`,"bindings":[{"kind":"secret","envName":"PRIVATE_PASSWORD","key":"private-key","ref":{"id":"private-ref","version":"1"}}]}]},` +
		`"componentFingerprints":[{"componentId":"private-component","fingerprint":"private-fingerprint"}]}`
}

func TestGetRevisionsProjectsOnlyMetadata(t *testing.T) {
	const latest = int64(9223372036854775807)
	var calls atomic.Int32
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodGet || r.Header.Get(wirejson.VaultAuthorizationHeader) != "" || r.ContentLength != 0 {
			t.Error("revision command did not use a read with the primary credential")
		}
		switch r.URL.RequestURI() {
		case revisionTestPath + "?pageSize=100":
			fmt.Fprint(w, revisionTestPage(revisionTestCursor, latest, 14))
		case revisionTestPath + "?pageSize=100&pageToken=" + revisionTestCursor:
			fmt.Fprint(w, revisionTestPage("", 7))
		case revisionTestPath + "/9223372036854775807":
			fmt.Fprint(w, revisionTestSnapshot(latest))
		default:
			t.Error("revision command used an unexpected resource path or query")
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	jsonEntry := func(n int64) string {
		return fmt.Sprintf(`{"revision":"%d","environmentId":%q,"createdAt":%q,"specDigest":%q}`, n, getTestEnv, revisionTestTime, revisionTestDigest)
	}
	var firstName string
	for _, tc := range []struct {
		args, want string
		calls      int32
	}{
		{"get revisions" + revisionTestEnvFlag, "REVISION CREATED 9223372036854775807 " + revisionTestTime + " 14 " + revisionTestTime + " 7 " + revisionTestTime, 2},
		{"get -o wide revisions" + revisionTestEnvFlag, "REVISION CREATED SPEC DIGEST ENV ID 9223372036854775807 " + revisionTestTime + " " +
			revisionTestDigest + " " + getTestEnv + " 14 " + revisionTestTime + " " + revisionTestDigest + " " + getTestEnv + " 7 " + revisionTestTime + " " + revisionTestDigest + " " + getTestEnv, 2},
		{"get revisions" + revisionTestEnvFlag + " -o json", `{"revisions":[` + jsonEntry(latest) + "," + jsonEntry(14) + "," + jsonEntry(7) + "]}", 2},
		{"get revisions" + revisionTestEnvFlag + " -o name", "revision/9223372036854775807\nrevision/14\nrevision/7", 2},
		{"get revision 9223372036854775807" + revisionTestEnvFlag + " -o name", "revision/9223372036854775807", 1},
		{"get revision 9223372036854775807" + revisionTestEnvFlag, "REVISION CREATED 9223372036854775807 " + revisionTestTime, 1},
		{"get revision 9223372036854775807" + revisionTestEnvFlag + " -o wide",
			"REVISION CREATED SPEC DIGEST ENV ID 9223372036854775807 " + revisionTestTime + " " + revisionTestDigest + " " + getTestEnv, 1},
	} {
		var out, diag bytes.Buffer
		before := calls.Load()
		code := run(t.Context(), strings.Fields(tc.args), &out, &diag)
		got := strings.TrimSpace(out.String())
		if strings.Contains(tc.want, "REVISION CREATED") {
			got = strings.Join(strings.Fields(got), " ")
		}
		if strings.HasPrefix(got, "revision/") && firstName == "" {
			firstName, _, _ = strings.Cut(got, "\n")
		}
		if code != 0 || got != tc.want || diag.Len() != 0 || calls.Load()-before != tc.calls {
			t.Errorf("%s: code %d, output %q, diagnostic %q", tc.args, code, &out, &diag)
		}
	}
	var out, diag bytes.Buffer
	args := strings.Fields("get " + firstName + revisionTestEnvFlag + " --output=json")
	if code := run(t.Context(), args, &out, &diag); code != 0 || out.String() != jsonEntry(latest)+"\n" || diag.Len() != 0 {
		t.Fatalf("name round trip exited %d, stdout %q, stderr %q", code, &out, &diag)
	}
	out.Reset()
	args = strings.Fields("spec show --env env/" + getTestEnv + " --revision " + firstName)
	if code := run(t.Context(), args, &out, &diag); code != 0 || !strings.Contains(out.String(), `"revision":"9223372036854775807"`) || diag.Len() != 0 {
		t.Fatalf("spec show with the same name exited %d, stdout %q, stderr %q", code, &out, &diag)
	}
}

func TestGetRevisionsEmptyHistory(t *testing.T) {
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, revisionTestPage(""))
	}))
	for format, want := range map[string]string{
		"table": "No revisions found.\n", "wide": "No revisions found.\n", "name": "", "json": "{\"revisions\":[]}\n",
	} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields("get revisions"+revisionTestEnvFlag+" -o "+format), &out, &diag); code != 0 || out.String() != want || diag.Len() != 0 {
			t.Errorf("empty %s output exited %d, stdout %q, stderr %q", format, code, &out, &diag)
		}
	}
}

func TestGetRevisionsRejectsInvalidResponsesBeforeOutput(t *testing.T) {
	for _, tc := range []struct {
		name, args   string
		responses    []string
		status, exit int
	}{
		{"wrong exact revision", "revision 42", []string{revisionTestSnapshot(41)}, 200, 1},
		{"revision not found", "revision 42", []string{`{"code":5,"message":"private-message","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"REVISION_NOT_FOUND"}]}`}, 404, 5},
		{"permission denied", "revisions", []string{`{"code":7,"message":"private-message","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"FORBIDDEN_ACTION"}]}`}, 403, 4},
		{"unordered page", "revisions", []string{revisionTestPage("", 7, 8)}, 200, 1},
		{"repeated revision across pages", "revisions", []string{revisionTestPage(revisionTestCursor, 8, 7), revisionTestPage("", 7)}, 200, 1},
		{"repeated cursor", "revisions", []string{revisionTestPage(revisionTestCursor, 8), revisionTestPage(revisionTestCursor, 7)}, 200, 1},
		{"cursor after revision one", "revisions", []string{revisionTestPage(revisionTestCursor, 1)}, 200, 1},
		{"empty page with cursor", "revisions", []string{revisionTestPage(revisionTestCursor)}, 200, 1},
		{"empty continuation", "revisions", []string{revisionTestPage(revisionTestCursor, 8), revisionTestPage("")}, 200, 1},
		{"invalid cursor", "revisions", []string{revisionTestPage(revisionTestQuery, 1)}, 200, 1},
		{"untrusted digest", "revisions", []string{strings.ReplaceAll(revisionTestPage("", 1), revisionTestDigest, revisionTestQuery)}, 200, 1},
		{"parent outside response contract", "revisions", []string{`{"specRevisions":[],"environmentId":"ien-0123456789abcdefh"}`}, 200, 1},
		{"noncanonical revision", "revisions", []string{strings.ReplaceAll(revisionTestPage("", 1), `"revision":"1"`, `"revision":1`)}, 200, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				index := int(calls.Add(1)) - 1
				if index >= len(tc.responses) {
					t.Error("unexpected follow-up revision request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("X-Request-ID", "private-header")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.responses[index])
			}))
			var out, diag bytes.Buffer
			args := strings.Fields("get " + tc.args + revisionTestEnvFlag + " -o json")
			if code := run(t.Context(), args, &out, &diag); code != tc.exit || out.Len() != 0 ||
				diag.Len() == 0 || strings.Contains(diag.String(), "private") || calls.Load() != int32(len(tc.responses)) {
				t.Errorf("invalid revision response exited %d, stdout %q, stderr %q", code, &out, &diag)
			}
		})
	}
}

func TestGetRevisionsRefusesPartialHistoryAtPageLimit(t *testing.T) {
	var calls atomic.Int32
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		page := calls.Add(1)
		fmt.Fprint(w, revisionTestPage(fmt.Sprintf("v1.private.revision-cursor-%d", page), 1000-int64(page)))
	}))
	var diag bytes.Buffer
	var out bytes.Buffer
	if code := run(t.Context(), strings.Fields("get revisions"+revisionTestEnvFlag), &out, &diag); code != 1 ||
		out.Len() != 0 || !strings.Contains(diag.String(), "exceeds 100 pages") || strings.Contains(diag.String(), "private") ||
		calls.Load() != revisionHistoryMaxPages {
		t.Fatalf("page limit exited %d after %d requests, stdout %q, stderr %q", code, calls.Load(), &out, &diag)
	}
}
