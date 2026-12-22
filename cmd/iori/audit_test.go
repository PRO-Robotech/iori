// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/wirejson"
)

const auditTestEnv = "ien-0123456789abcdefg"

func TestAuditListUsesPrimaryProfileAndPaginates(t *testing.T) {
	const cursor = "v1.key.audit-fixture-cursor"
	const path = "/iori/v1/environments/" + auditTestEnv + "/auditEvents"
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.ContentLength != 0 || r.Header.Get(wirejson.VaultAuthorizationHeader) != "" {
			t.Error("audit list did not use an ordinary GET with the primary credential")
		}
		switch r.URL.RequestURI() {
		case path + "?pageSize=1":
			fmt.Fprint(w, `{"auditEvents":[{"eventId":"11111111-1111-4111-8111-111111111111",`+
				`"requestId":"22222222-2222-4222-8222-222222222222","eventAt":"2026-12-16T20:00:00.123Z",`+
				`"subjectId":"user","clientId":"cli","action":"ReadSecretValue","outcome":"read",`+
				`"address":{"environmentId":"`+auditTestEnv+`","applicationId":"iap-0123456789abcdefg",`+
				`"projectId":"project","accountId":"account"}}],"nextPageToken":"`+cursor+`"}`)
		case path + "?pageSize=1&pageToken=" + cursor:
			fmt.Fprint(w, `{"auditEvents":[]}`)
		default:
			t.Errorf("unexpected audit request %s", r.URL.RequestURI())
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	var output, diagnostics bytes.Buffer
	args := []string{"audit", "list", "--env", "env/" + auditTestEnv, "--page-size", "1", "--profile", "fixture"}
	if code := run(t.Context(), args, &output, &diagnostics); code != 0 || diagnostics.Len() != 0 {
		t.Fatalf("audit list exited %d, diagnostics %s", code, &diagnostics)
	}
	var firstPage struct {
		AuditEvents   []struct{ Action string }
		NextPageToken string
	}
	if err := json.Unmarshal(output.Bytes(), &firstPage); err != nil || len(firstPage.AuditEvents) != 1 ||
		firstPage.AuditEvents[0].Action != "ReadSecretValue" || firstPage.NextPageToken != cursor ||
		strings.Contains(output.String(), `"operationId"`) {
		t.Fatalf("unexpected first audit page %s", &output)
	}
	output.Reset()
	var finalPage map[string]json.RawMessage
	if code := run(t.Context(), append(args, "--page-token", firstPage.NextPageToken), &output, &diagnostics); code != 0 ||
		diagnostics.Len() != 0 || json.Unmarshal(output.Bytes(), &finalPage) != nil ||
		len(finalPage) != 1 || string(finalPage["auditEvents"]) != "[]" {
		t.Fatalf("audit continuation exited %d, output %s, diagnostics %s", code, &output, &diagnostics)
	}
}

func TestAuditListRejectsInvalidInputAndHonorsServerDenials(t *testing.T) {
	const requestID = "22222222-2222-4222-8222-222222222222"
	const untrusted = "untrusted-error-details"
	denials := []struct {
		status, rpcCode, exit int
		reason                string
	}{
		{http.StatusUnauthorized, 16, 3, "AUTHN_REQUIRED"},
		{http.StatusForbidden, 7, 4, "FORBIDDEN_ACTION"},
		{http.StatusNotFound, 5, 5, "TARGET_NOT_FOUND"},
		{http.StatusBadRequest, 3, 2, "INVALID_CURSOR"},
	}
	var calls atomic.Int32
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		i := int(calls.Add(1)) - 1
		if i >= len(denials) {
			t.Error("audit list made an unexpected request")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		denial := denials[i]
		w.Header().Set("X-Request-Id", requestID)
		w.WriteHeader(denial.status)
		fmt.Fprintf(w, `{"code":%d,"message":%q,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":%q,"reason":%q}]}`,
			denial.rpcCode, untrusted, apierror.Domain, denial.reason)
	}))
	args := []string{"audit", "list", "--env", auditTestEnv}
	for _, invalid := range [][]string{
		{"audit", "list"},
		{"audit", "list", "--env", "other/environment"},
		{"audit", "delete", "--env", auditTestEnv},
		append(args, "--page-size", "101"),
		append(args, "--page-token="),
		append(args, "--page-token", "v1.key.cursor&url=untrusted"),
		append(args, "--output", "text"),
	} {
		var output, diagnostics bytes.Buffer
		if code := run(t.Context(), invalid, &output, &diagnostics); code != 2 || output.Len() != 0 ||
			diagnostics.Len() == 0 || calls.Load() != 0 {
			t.Fatalf("invalid audit request exited %d, stdout %q, stderr %q", code, &output, &diagnostics)
		}
	}
	for _, denial := range denials {
		t.Run(denial.reason, func(t *testing.T) {
			var output, diagnostics bytes.Buffer
			code := run(t.Context(), append(args, "--page-token", "v1.key.audit-denial-cursor"), &output, &diagnostics)
			if code != denial.exit || output.Len() != 0 || !strings.Contains(diagnostics.String(), denial.reason) ||
				!strings.Contains(diagnostics.String(), requestID) || strings.Contains(diagnostics.String(), untrusted) {
				t.Fatalf("audit rejection exited %d, stdout %q, stderr %q", code, &output, &diagnostics)
			}
		})
	}
	if calls.Load() != int32(len(denials)) {
		t.Fatalf("audit list made %d requests", calls.Load())
	}
}

func TestGetEventsUsesTheExistingAuditPageAndOutput(t *testing.T) {
	const cursor = "v1.key.audit-events-cursor"
	const eventID = "11111111-1111-4111-8111-111111111111"
	const requestID = "22222222-2222-4222-8222-222222222222"
	const operationID = "ior00000000000000001"
	const path = "/iori/v1/environments/" + auditTestEnv + "/auditEvents"
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get(wirejson.VaultAuthorizationHeader) != "" || r.ContentLength != 0 {
			t.Error("get events did not reuse the ordinary audit read")
		}
		switch r.URL.RequestURI() {
		case path + "?pageSize=1":
			fmt.Fprintf(w, `{"auditEvents":[{"eventId":%q,"requestId":%q,"operationId":%q,"eventAt":"2026-12-16T20:00:00.123Z",`+
				`"subjectId":"operator-fixture","clientId":"cli-fixture","action":"ReplaceSpec","outcome":"saved",`+
				`"revision":"9","assignmentGeneration":"2","address":{"environmentId":%q,`+
				`"applicationId":"iap-0123456789abcdefg","projectId":"project","accountId":"account"}}],"nextPageToken":%q}`,
				eventID, requestID, operationID, auditTestEnv, cursor)
		case path + "?pageSize=1&pageToken=" + cursor:
			fmt.Fprint(w, `{"auditEvents":[]}`)
		default:
			t.Error("get events did not keep the exact environment and audit pagination")
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	read := func(args ...string) (string, string) {
		t.Helper()
		var out, diag bytes.Buffer
		if code := run(t.Context(), args, &out, &diag); code != 0 {
			t.Fatalf("audit read exited %d with diagnostics %s", code, &diag)
		}
		return out.String(), diag.String()
	}
	scoped := []string{"get", "events", "--for", "env/" + auditTestEnv, "--page-size", "1"}
	table, hints := read(scoped...)
	for _, value := range []string{"TIME (UTC)", "ACTION", "OUTCOME", "REVISION", "OPERATION ID",
		"2026-12-16T20:00:00.123Z", "ReplaceSpec", "saved", "9", operationID} {
		if !strings.Contains(table, value) {
			t.Fatalf("event table omitted %q", value)
		}
	}
	if strings.Contains(table+hints, cursor) || strings.Contains(table, eventID) || !strings.Contains(hints, "--page-token TOKEN") {
		t.Fatal("event table exposed its cursor, included wide fields, or omitted navigation")
	}
	wide, _ := read(append(scoped, "-o", "wide")...)
	for _, value := range []string{eventID, requestID, "operator-fixture", "cli-fixture", "ASSIGNMENT"} {
		if !strings.Contains(wide, value) {
			t.Fatalf("wide event table omitted %q", value)
		}
	}
	eventJSON, hints := read(append(scoped, "-o", "json")...)
	for _, tc := range []struct{ format, output string }{
		{"table", table},
		{"wide", wide},
		{"json", eventJSON},
	} {
		oldOutput, oldDiagnostics := read(append(scoped, "-o", tc.format)...)
		newOutput, newDiagnostics := read(append(scoped[1:], "-o", tc.format)...)
		if newOutput != tc.output || newOutput != oldOutput || newDiagnostics != oldDiagnostics {
			t.Fatalf("events changed %s output or diagnostics", tc.format)
		}
	}
	auditJSON, auditHints := read("audit", "list", "--env", auditTestEnv, "--page-size", "1")
	if eventJSON != auditJSON || hints != "" || auditHints != "" || !strings.Contains(eventJSON, cursor) {
		t.Fatal("get events changed the existing audit JSON response and pagination")
	}
	empty, hints := read("events", "--env", auditTestEnv, "--page-size", "1", "--page-token", cursor, "-o", "json")
	if empty != "{\"auditEvents\":[]}\n" || hints != "" {
		t.Fatalf("unexpected final audit page %q with hints %q", empty, hints)
	}
}

func TestGetEventsRequiresOneEnvironmentAndPreservesAccessDenials(t *testing.T) {
	var calls atomic.Int32
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"code":7,"message":"private audit refusal","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo",`+
			`"domain":"iori.kacho.cloud","reason":"FORBIDDEN_ACTION"}]}`)
	}))
	for _, invalid := range []string{
		"get events", "get events --for " + auditTestEnv, "get events --for project/prj00000000000000001",
		"get events --for env/" + auditTestEnv + " --env " + auditTestEnv,
		"get events --env " + auditTestEnv + " --env " + auditTestEnv,
		"get events --env " + auditTestEnv + " -o name",
		"get events --env " + auditTestEnv + " --page-size 101",
		"get events --env " + auditTestEnv + " --page-token=",
		"get events --env " + auditTestEnv + " --watch", "get apps --for env/" + auditTestEnv,
		"describe env/" + auditTestEnv + " --for env/" + auditTestEnv,
	} {
		forms := []string{invalid}
		if alias, ok := strings.CutPrefix(invalid, "get events"); ok {
			forms = append(forms, "events"+alias)
		}
		for _, form := range forms {
			var out, diag bytes.Buffer
			if exit := run(t.Context(), strings.Fields(form), &out, &diag); exit != 2 || out.Len() != 0 ||
				diag.Len() == 0 || calls.Load() != 0 {
				t.Fatalf("invalid command %q reached a request, exit=%d", form, exit)
			}
		}
	}
	for _, verb := range []string{"get events", "events"} {
		var out, diag bytes.Buffer
		if exit := run(t.Context(), strings.Fields(verb+" --for env/"+auditTestEnv), &out, &diag); exit != 4 ||
			out.Len() != 0 || !strings.Contains(diag.String(), "FORBIDDEN_ACTION") ||
			strings.Contains(diag.String(), "private audit refusal") {
			t.Fatalf("%s did not preserve the server's audit access denial", verb)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("wanted two denied reads, got %d requests", calls.Load())
	}
}

func TestGetEventsHelpInBothModes(t *testing.T) {
	for _, mode := range []helpMode{localHelp, attachedConsoleHelp} {
		for _, line := range []string{"get events --help", "events --help", "events -h"} {
			var out, diag bytes.Buffer
			if exit := runStandardCommand(t.Context(), strings.Fields(line), mode, &out, &diag); exit != 0 ||
				diag.Len() != 0 || !strings.Contains(out.String(), "get events --for env/ENV_ID -o wide") ||
				!strings.Contains(out.String(), "--page-token TOKEN") || !strings.Contains(out.String(), "readAudit") ||
				strings.Contains(out.String(), "-o name") || strings.Contains(out.String(), "iori events") != (mode == localHelp) {
				t.Fatalf("incorrect %q in mode %v, stdout=%q stderr=%q", line, mode, &out, &diag)
			}
		}
	}
}
