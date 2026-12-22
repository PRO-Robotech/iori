// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/cliportal/portalroute"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	diagnosticFixtureEnv     = "ien-0123456789abcdefg"
	diagnosticFixtureRequest = "40a03bdc-b55f-4944-97dd-dc8a43aecae8"
	diagnosticFixtureBearer  = "fixture-private-value"
)

type diagnosticFixtureTransport func(*http.Request) (*http.Response, error)

func (f diagnosticFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func diagnosticFixture(t *testing.T, path string, status int, body string) *Handler {
	t.Helper()
	client, err := ioriclient.NewLocalReader("https://iori.example.test", func(context.Context) (ioriclient.Credential, error) {
		return ioriclient.Credential{Bearer: diagnosticFixtureBearer, SubjectID: "user", ClientID: "cli"}, nil
	}, diagnosticFixtureTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/iori/v1/environments/"+diagnosticFixtureEnv+path {
			t.Errorf("unexpected SDK request %s %s", r.Method, r.URL.RequestURI())
		}
		if r.Header.Get("Authorization") != "Bearer "+diagnosticFixtureBearer {
			t.Error("SDK read did not use the verified browser credential")
		}
		return &http.Response{
			StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}, "X-Request-Id": {diagnosticFixtureRequest}},
			Body: io.NopCloser(strings.NewReader(body)),
		}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	return &Handler{revisions: client}
}

func diagnosticFixtureJSON(t *testing.T, got any, want string) {
	t.Helper()
	data, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var actual, expected any
	if err := json.Unmarshal(data, &actual); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(want), &expected); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(actual, expected) {
		t.Fatalf("unexpected browser projection\ngot:  %s\nwant: %s", data, want)
	}
}

func TestDiagnosticAuditEvents(t *testing.T) {
	const address = `{"accountId":"account","projectId":"project","applicationId":"iap-0123456789abcdefg","environmentId":"` + diagnosticFixtureEnv + `"}`
	const statusEvent = `{"eventAt":"2026-12-22T09:28:00.123Z","action":"ReportStatus","outcome":"accepted",` +
		`"eventId":"11111111-1111-4111-8111-111111111111","requestId":"` + diagnosticFixtureRequest + `",` +
		`"subjectId":"user","clientId":"cli","operationId":"ior0123456789abcdefg","revision":"9007199254740993",` +
		`"assignmentGeneration":"9223372036854775807"}`
	const readEvent = `{"eventAt":"2026-12-22T09:27:00Z","action":"ReadSecretValue","outcome":"read",` +
		`"eventId":"11111111-1111-4111-8111-111111111112","requestId":"` + diagnosticFixtureRequest + `","subjectId":"user","clientId":"cli"}`
	appendAddress := func(event string) string {
		return strings.TrimSuffix(event, "}") + `,"address":` + address + `}`
	}
	const pagePath = "/auditEvents?pageSize=25&pageToken=first-test-cursor"
	const next = `"nextPageToken":"second-test-cursor"`
	response := `{"auditEvents":[` + appendAddress(statusEvent) + `,` + appendAddress(readEvent) + `],` + next + `}`
	h := diagnosticFixture(t, pagePath, http.StatusOK, response)
	route := portalroute.Route{Scope: "events", ID: diagnosticFixtureEnv}
	view, meta, err := h.diagnosticLogs(t.Context(), route, time.Time{}, "first-test-cursor")
	if err != nil || meta.RequestID != diagnosticFixtureRequest {
		t.Fatalf("audit read = %+v, %v", meta, err)
	}
	diagnosticFixtureJSON(t, view, `{"items":[`+statusEvent+`,`+readEvent+`],"next":"second-test-cursor"}`)

	h = diagnosticFixture(t, pagePath, http.StatusOK, `{"auditEvents":[],"nextPageToken":"first-test-cursor"}`)
	view, _, err = h.diagnosticLogs(t.Context(), route, time.Time{}, "first-test-cursor")
	if err == nil || view != nil {
		t.Fatalf("audit read accepted a repeated cursor: %v, %v", view, err)
	}

	h = diagnosticFixture(t, "/auditEvents?pageSize=25", http.StatusOK, `{"auditEvents":[]}`)
	view, _, err = h.diagnosticLogs(t.Context(), route, time.Time{}, "")
	if err != nil {
		t.Fatal(err)
	}
	diagnosticFixtureJSON(t, view, `{"items":[]}`)
}

func TestDiagnosticLogSources(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 29, 0, 987654321, time.FixedZone("MSK", 3*60*60))
	const workloadEvent = `{"timestamp":"2026-12-22T12:28:00.123+03:00","podName":"app\u202epod",` +
		`"container":"app","stream":"stderr","message":"Привет\n\u001b[31m\u009b\u2066<img>\u2069",` +
		`"origin":"https://private.example.test","credential":"fixture-private-value"}`
	const workloadRow = `{"timestamp":"2026-12-22T09:28:00.123Z","podName":"\"app\\u202epod\"",` +
		`"container":"app","stream":"stderr","message":"\"Привет\\n\\x1b[31m\\u009b\\u2066<img>\\u2069\""}`
	const ingressEvent = `{"timestamp":"2026-12-22T09:28:00.123Z","method":"GET","status":200,` +
		`"durationMs":9,"bytesReceived":9007199254740993,"bytesSent":9223372036854775807,"path":"/private"}`
	const ingressRow = `{"timestamp":"2026-12-22T09:28:00.123Z","method":"GET","status":"200",` +
		`"durationMs":"9","bytesReceived":"9007199254740993","bytesSent":"9223372036854775807"}`
	for _, tc := range []struct {
		scope, api, database string
		fixture, row         string
		count                int
	}{
		{"application-logs", "applicationLogs", "", workloadEvent, workloadRow, 1},
		{"build-logs", "buildLogs", "", workloadEvent, workloadRow, 100},
		{"ingress-logs", "ingressLogs", "", ingressEvent, ingressRow, 1},
		{"database-logs", "databaseLogs", "store", workloadEvent, workloadRow, 1},
		{"application-logs", "applicationLogs", "", workloadEvent, workloadRow, 0},
	} {
		t.Run(tc.scope+"/"+fmt.Sprint(tc.count), func(t *testing.T) {
			start, end := now.Unix()-900, now.Unix()
			path := "/" + tc.api + "?"
			if tc.database != "" {
				path += "database=" + tc.database + "&"
			}
			path += fmt.Sprintf("end=%d&limit=100&start=%d", end, start)
			events := strings.TrimSuffix(strings.Repeat(tc.fixture+",", tc.count), ",")
			body := fmt.Sprintf(`{"start":%d,"end":%d,"limit":100,"events":[%s]}`, start, end, events)
			h := diagnosticFixture(t, path, http.StatusOK, body)
			route := portalroute.Route{Scope: tc.scope, ID: diagnosticFixtureEnv, Database: tc.database}
			view, meta, err := h.diagnosticLogs(t.Context(), route, now, "")
			if err != nil || meta.RequestID != diagnosticFixtureRequest {
				t.Fatalf("log read = %+v, %v", meta, err)
			}
			rows := strings.TrimSuffix(strings.Repeat(tc.row+",", tc.count), ",")
			want := fmt.Sprintf(`{"start":"2026-12-22T09:14:00Z","end":"2026-12-22T09:29:00Z","limit":100,"limitReached":%t,"events":[%s]}`,
				tc.count == 100, rows)
			diagnosticFixtureJSON(t, view, want)
		})
	}
}

func TestDiagnosticLogReadFailure(t *testing.T) {
	now := time.Unix(1797931740, 0)
	path := fmt.Sprintf("/databaseLogs?database=store&end=%d&limit=100&start=%d", now.Unix(), now.Unix()-900)
	const body = `{"code":7,"message":"private.example.test","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo",` +
		`"reason":"FORBIDDEN_ACTION","domain":"iori.kacho.cloud"}]}`
	h := diagnosticFixture(t, path, http.StatusForbidden, body)
	route := portalroute.Route{Scope: "database-logs", ID: diagnosticFixtureEnv, Database: "store"}
	view, meta, err := h.diagnosticLogs(t.Context(), route, now, "")
	var apiError *ioriclient.APIError
	if view != nil || meta.HTTPStatus != http.StatusForbidden || meta.RequestID != diagnosticFixtureRequest ||
		!errors.As(err, &apiError) || apiError.Reason != "FORBIDDEN_ACTION" {
		t.Fatalf("denied log read = %v, %+v, %v", view, meta, err)
	}
}
