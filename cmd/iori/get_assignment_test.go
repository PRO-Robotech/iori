// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/wirejson"
)

const (
	getAssignmentEnv     = " --env " + getTestEnv
	getAssignmentPath    = "/iori/v1/environments/" + getTestEnv + "/controllerAssignment"
	getAssignmentAddress = `{"accountId":"account","projectId":"` + getTestProject + `","applicationId":"` + getTestApp +
		`","environmentId":"` + getTestEnv + `"}`
	getAssignmentEmpty   = `{"address":` + getAssignmentAddress + `,"state":"not_requested","lastGeneration":"0"}`
	getAssignmentPlan    = `,"planState":"usable","protectedTargetsDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`
	getAssignmentPending = `{"address":` + getAssignmentAddress + `,"state":"pending_barrier","lastGeneration":"1",` +
		`"pending":{"generation":"1","controllerSubjectId":"controller-a","requestedAt":"2026-12-19T10:30:00Z"}` + getAssignmentPlan
	getAssignmentActiveEntry = `{"generation":"1","controllerSubjectId":"controller-a","requestedAt":"2026-12-19T10:30:00Z","activatedAt":"2026-12-19T10:30:01Z"}`
	getAssignmentActive      = `{"address":` + getAssignmentAddress + `,"state":"active","lastGeneration":"1","active":` +
		getAssignmentActiveEntry + getAssignmentPlan
	getAssignmentNext = `{"address":` + getAssignmentAddress + `,"state":"pending_barrier","lastGeneration":"2",` +
		`"pending":{"generation":"2","controllerSubjectId":"controller-b","requestedAt":"2026-12-19T10:30:02Z"},"active":` +
		getAssignmentActiveEntry + getAssignmentPlan
)

func TestGetAssignmentSyntaxAndHelp(t *testing.T) {
	t.Setenv("IORI_PROFILE", "default")
	for _, args := range []string{
		"get assignment", "get assignment --env private", "get assignment" + getAssignmentEnv + getAssignmentEnv,
		"get assignment " + getTestEnv, "get assignment/" + getTestEnv + getAssignmentEnv,
		"get assignment/" + getTestEnv + "/private", "get assignment/" + getTestApp, "get assignment --env=" + getTestEnv + ":assignController",
		"get assignment" + getAssignmentEnv + " --project=" + getTestProject, "get assignment" + getAssignmentEnv + " --account=",
		"get assignment" + getAssignmentEnv + " --app=", "get assignment" + getAssignmentEnv + " --page-size 0",
		"get assignment" + getAssignmentEnv + " --page-token private",
	} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields(args), &out, &diag); code != 2 ||
			out.Len() != 0 || diag.Len() == 0 || strings.Contains(diag.String(), "private") {
			t.Errorf("invalid assignment arguments yielded exit %d, stdout %q, stderr %q", code, &out, &diag)
		}
	}
	var out, diag bytes.Buffer
	args := []string{"get", "assignment", "--help"}
	if code := run(t.Context(), args, &out, &diag); code != 0 ||
		!strings.Contains(out.String(), "\n  iori get assignment --env ENV_ID\n") || diag.Len() != 0 {
		t.Fatalf("local help yielded exit %d, stdout %q, stderr %q", code, &out, &diag)
	}
	out.Reset()
	if code := runAttachedAdminCommand(t.Context(), args, &out, &diag); code != 0 ||
		!strings.Contains(out.String(), "\n  get assignment --env ENV_ID\n") || diag.Len() != 0 {
		t.Fatalf("attached help yielded exit %d, stdout %q, stderr %q", code, &out, &diag)
	}
}

func TestGetAssignmentFormatsAndAttachedConsole(t *testing.T) {
	const table = "STATE GENERATION CONTROLLER ID "
	for _, tc := range []struct {
		name, body, want string
		wide             string
	}{
		{"not requested", getAssignmentEmpty, table + "not_requested 0 -", ""},
		{"after first assignment", getAssignmentPending, table + "pending_barrier 1 controller-a", ""},
		{"after first activation", getAssignmentActive, table + "active 1 controller-a", ""},
		{"during reassignment", getAssignmentNext, table + "pending_barrier 2 controller-b",
			table + "ENV ID PLAN ACTIVE GENERATION ACTIVE CONTROLLER ID pending_barrier 2 controller-b " + getTestEnv + " usable 1 controller-a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			dir := protectedFixtureDir(t)
			configureReadCommandFixture(t, dir, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodGet || r.URL.RequestURI() != getAssignmentPath || r.ContentLength != 0 ||
					r.Header.Get(wirejson.VaultAuthorizationHeader) != "" || r.Header.Get(wirejson.RegistrationAuthorizationHeader) != "" {
					t.Error("assignment did not use the scoped primary GET")
				}
				_, _ = io.WriteString(w, tc.body)
			}))
			var out, diag bytes.Buffer
			base := "get assignment" + getAssignmentEnv
			check := func(args string) {
				t.Helper()
				out.Reset()
				before := calls.Load()
				if code := run(t.Context(), strings.Fields(args), &out, &diag); code != 0 || diag.Len() != 0 || calls.Load()-before != 1 {
					t.Fatalf("assignment yielded exit %d, requests %d, stdout %q, stderr %q", code, calls.Load()-before, &out, &diag)
				}
			}
			canonicalOutput := func() string {
				t.Helper()
				var compact bytes.Buffer
				if err := json.Compact(&compact, out.Bytes()); err != nil {
					t.Fatalf("invalid assignment JSON: %v", err)
				}
				return compact.String()
			}
			check(base)
			if got := strings.Join(strings.Fields(out.String()), " "); got != tc.want {
				t.Fatalf("table: %q, want %q", got, tc.want)
			}
			if tc.wide != "" {
				check(base + " -o wide")
				if got := strings.Join(strings.Fields(out.String()), " "); got != tc.wide {
					t.Fatalf("wide: %q, want %q", got, tc.wide)
				}
			}
			check(base + " -o name")
			if out.String() != "assignment/"+getTestEnv+"\n" {
				t.Fatalf("unexpected name %q", &out)
			}
			check("get " + strings.TrimSpace(out.String()) + " -o json")
			if canonicalOutput() != tc.body {
				t.Fatalf("name round trip produced %q, want %q", &out, tc.body)
			}

			profiles := filepath.Join(dir, "iori", "profiles")
			data, err := os.ReadFile(filepath.Join(profiles, "fixture.json"))
			if err != nil {
				t.Fatal(err)
			}
			writeFixture(t, filepath.Join(profiles, "default.json"), data)
			t.Setenv("IORI_PROFILE", "default")
			out.Reset()
			args := []string{"get", "assignment", "--env", "env/" + getTestEnv, "-o", "json"}
			before := calls.Load()
			if code := runAttachedAdminCommand(t.Context(), args, &out, &diag); code != 0 ||
				canonicalOutput() != tc.body || diag.Len() != 0 || calls.Load()-before != 1 {
				t.Fatalf("attached assignment yielded exit %d, requests %d, stdout %q, stderr %q", code, calls.Load()-before, &out, &diag)
			}
		})
	}
}

func TestGetAssignmentDoesNotPrintDeniedOrSubstitutedResponses(t *testing.T) {
	for _, tc := range []struct {
		name, body   string
		status, exit int
	}{
		{"forbidden", `{"code":7,"message":"private remote payload","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"FORBIDDEN_ACTION"}]}`, 403, 4},
		{"not found", `{"code":5,"message":"private remote payload","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"TARGET_NOT_FOUND"}]}`, 404, 5},
		{"other environment", strings.Replace(getAssignmentEmpty, getTestEnv, "ien-1123456789abcdefg", 1), 200, 1},
		{"wrong controller generation", strings.Replace(getAssignmentPending, `"generation":"1"`, `"generation":"2"`, 1), 200, 1},
		{"untrusted controller", strings.Replace(getAssignmentPending, "controller-a", "private/target", 1), 200, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			for _, format := range []string{"table", "wide", "name", "json"} {
				var out, diag bytes.Buffer
				args := strings.Fields("get assignment" + getAssignmentEnv + " -o " + format)
				before := calls.Load()
				if code := run(t.Context(), args, &out, &diag); code != tc.exit || out.Len() != 0 ||
					diag.Len() == 0 || strings.Contains(diag.String(), "private") || calls.Load()-before != 1 {
					t.Errorf("%s yielded exit %d, requests %d, stdout %q, stderr %q", format, code, calls.Load()-before, &out, &diag)
				}
			}
		})
	}
}
