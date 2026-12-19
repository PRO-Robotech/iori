// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func restrictedEnvironmentFixture() string {
	return strings.Replace(describeTestEnvironment("restricted", "prod"), `,"writePrecondition":"private-write-precondition"`, "", 1)
}

func runEnvironmentSummaryFixture(t *testing.T, argv []string, view, status string) (string, string, int) {
	t.Helper()
	var calls atomic.Int32
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.ContentLength != 0 || r.Header.Get("X-Iori-Vault-Authorization") != "" || r.Header.Get("X-Iori-Registration-Authorization") != "" {
			t.Error("unexpected credential, method or body")
		}
		switch calls.Add(1) {
		case 1:
			if r.URL.RequestURI() == describeTestPath {
				fmt.Fprint(w, view)
				return
			}
		case 2:
			// A summary has no revision. Read the current status exactly once,
			// without inventing a pin or loading the spec or its history.
			if status != "" && r.URL.RequestURI() == describeTestPath+"/status" {
				fmt.Fprint(w, status)
				return
			}
		}
		t.Errorf("unexpected request %q", r.URL.RequestURI())
		w.WriteHeader(http.StatusNotFound)
	}))
	var out, diagnostics bytes.Buffer
	code := run(t.Context(), append(argv, "--profile", "fixture"), &out, &diagnostics)
	var want int32 = 1
	if status != "" {
		want++
	}
	if n := calls.Load(); n != want {
		t.Errorf("got %d calls, want %d", n, want)
	}
	return out.String(), diagnostics.String(), code
}

func TestEnvironmentSummaryGetAndDescribe(t *testing.T) {
	v := restrictedEnvironmentFixture()
	ready := describeTestReady(describeTestEndpoint)
	empty := fmt.Sprintf(`{"address":%s,"revision":"0","desiredRevision":"0","evaluatedAt":%q,
  "state":"spec_absent","result":"wait","nextAction":"wait","pendingRouteRetirements":0,"diagnostics":[]}`, promotionTestAddress(getTestEnv), describeTestTime)
	for _, tc := range []struct {
		name   string
		args   []string
		status string
		want   []string
	}{
		{"get", []string{"get", "env/" + getTestEnv, "-o", "json"}, "", []string{getTestEnv, `"specState":"restricted"`}},
		{"describe", []string{"describe", "env", getTestEnv}, ready, []string{getTestEnv, "restricted", describeTestRevision, "ready", describeTestEndpoint}},
		{"json", []string{"describe", "env/" + getTestEnv, "-o", "json"}, ready, []string{`"specState":"restricted"`, describeTestRevision, `"result":"ready"`}},
		{"no revision", []string{"describe", "env/" + getTestEnv}, empty, []string{"restricted", "spec_absent", "Ask the environment owner"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, diag, code := runEnvironmentSummaryFixture(t, tc.args, v, tc.status)
			if code != 0 || diag != "" {
				t.Fatalf("exit %d, stderr %q", code, diag)
			}
			for _, s := range tc.want {
				if !strings.Contains(out, s) {
					t.Errorf("missing %q in %s", s, out)
				}
			}
			for _, s := range []string{"private-", "writePrecondition", "databaseOrderTargets", "--revision 0", "iori deploy", "--spec ", "specDigest"} {
				if strings.Contains(out, s) {
					t.Errorf("unexpected %q in %s", s, out)
				}
			}
		})
	}
}

func TestEnvironmentSummaryRequiresExactShapeAndScope(t *testing.T) {
	v := restrictedEnvironmentFixture()
	extra := func(field string) string { return strings.TrimSuffix(v, "}") + "," + field + "}" }
	ready := describeTestReady(describeTestEndpoint)
	for _, tc := range []struct{ name, view, status string }{
		{"write token", describeTestEnvironment("restricted", "prod"), ""},
		{"explicit null", extra(`"current":null`), ""},
		{"orders", extra(`"databaseOrderTargets":[]`), ""},
		{"nil token", extra(`"writePrecondition":null`), ""},
		{"draft", strings.Replace(v, "confirmed", "pending", 1), ""},
		{"sibling", v, strings.Replace(ready, getTestApp, "iap-00000000000000002", 1)},
		{"noncurrent", v, strings.Replace(ready, `"desiredRevision":"9007199254740993"`, `"desiredRevision":"9007199254740994"`, 1)},
		{"expired", v, strings.Replace(ready, "T12:02:00Z", "T12:00:00Z", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, diag, code := runEnvironmentSummaryFixture(t, []string{"describe", "env/" + getTestEnv}, tc.view, tc.status)
			if code == 0 || out != "" || strings.Contains(diag, "private-") {
				t.Fatalf("accepted or exposed a malformed summary: code=%d out=%q diagnostics=%q", code, out, diag)
			}
		})
	}
}

func TestEnvironmentSummaryCannotStandInForFullView(t *testing.T) {
	out, diag, code := runEnvironmentSummaryFixture(t, []string{"get", "databases", "--env", getTestEnv}, restrictedEnvironmentFixture(), "")
	if code != 4 || out != "" || !strings.Contains(diag, "readEnvironment") {
		t.Fatalf("exit %d, out=%q, stderr=%q", code, out, diag)
	}
}
