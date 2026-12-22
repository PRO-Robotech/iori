//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/cliportal/portalroute"
	dbmetrics "github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	workloadusage "github.com/PRO-Robotech/iori/internal/workloadusage/contract"
)

const (
	consoleDiagnosticsPath = "/console/environments/" + consoleEnv
	consoleDiagnosticsAPI  = "/iori/v1/environments/" + consoleEnv
	consoleEventCursor     = "diagnostics_next_page"
	consoleDatabaseOrder   = "primary"
	consoleDatabaseClass   = "postgres-small"
	consoleDatabaseSource  = "db-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	consoleOtherSource     = "db-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	consolePrivateField    = "diagnostic-private-value"
	consoleOtherEnv        = "ien-00000000000000002"
	consoleApplicationLog  = "diagnostic-application-log <diagnostic-log-text>"
	consoleBuildLog        = "diagnostic-build-log"
	consoleDatabaseLog     = "diagnostic-database-log"
)

func (a *consoleAuthority) diagnosticsAPI(t *testing.T, w http.ResponseWriter, r *http.Request) bool {
	t.Helper()
	const address = `{"environmentId":"` + consoleEnv + `","applicationId":"` + consoleApp + `","accountId":"acc-test","projectId":"prj-test"}`
	const ordersPath = consoleDiagnosticsAPI + "/databaseRequests/" + consoleDatabaseOrder
	wantPrefer := ""
	if r.URL.Path == consoleDiagnosticsAPI+"/resources" {
		wantPrefer = workloadusage.IOPreference
	}
	if prefer := strings.Join(r.Header.Values("Prefer"), ","); prefer != wantPrefer {
		t.Errorf("public reads received Prefer %q, want %q on %s", prefer, wantPrefer, r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
		return true
	}
	if r.URL.Path == consoleDiagnosticsAPI || r.URL.Path == "/iori/v1/environments/"+consoleOtherEnv {
		// EnvironmentService.Get checks read access itself because the route
		// also serves drafts. This fixture only has a confirmed environment.
		ctx := access.WithTraceID(r.Context(), "40a03bdc-b55f-4944-97dd-dc8a43aecae8")
		actor, err := a.Authenticate(ctx, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		allowed, checkErr := a.Check(ctx, actor, "iori_environment:"+strings.TrimPrefix(r.URL.Path, "/iori/v1/environments/"), "v_readenvironment")
		if err != nil || checkErr != nil || !allowed {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"code":5,"message":"`+consolePrivateField+`","details":[
				{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TARGET_NOT_FOUND","domain":"iori.kacho.cloud"}]}`)
			return true
		}
		fmt.Fprintf(w, `{"environment":{"id":%q,"applicationId":%q,"accountId":"acc-test","projectId":"prj-test",
			"name":"staging","registration":"confirmed","createdAt":"2026-12-20T10:00:00Z"},
			"specState":"present","writePrecondition":%q,"current":{"revision":"7","normalizationVersion":1,
			"specDigest":"sha256:%s","createdAt":"2026-12-21T10:00:00Z",
			"spec":{"schemaVersion":"2","components":[{"componentId":%q}],
			"databaseRequests":[{"id":%q,"class":%q}]}},
			"databaseOrderTargets":[{"requestId":%q,"sourceId":%q}]}`,
			consoleEnv, consoleApp, consolePrivateField, strings.Repeat("a", 64), consolePrivateField,
			consoleDatabaseOrder, consoleDatabaseClass, consoleDatabaseOrder, consoleDatabaseSource)
		return true
	}
	source := consoleDatabaseSource
	if a.wrongSource.Load() {
		source = consoleOtherSource
	}
	switch r.URL.Path {
	case consoleDiagnosticsAPI + "/auditEvents":
		action, outcome, revision, suffix, next := "ReportStatus", "accepted", "7", "1", `,"nextPageToken":"`+consoleEventCursor+`"`
		switch r.URL.RawQuery {
		case "pageSize=25":
		case "pageSize=25&pageToken=" + consoleEventCursor:
			action, outcome, revision, suffix, next = "ReplaceSpec", "saved", "6", "2", ""
		default:
			t.Errorf("unexpected audit query %q", r.URL.RawQuery)
			w.WriteHeader(http.StatusBadRequest)
			return true
		}
		fmt.Fprintf(w, `{"auditEvents":[{"eventAt":"2026-12-22T09:28:00.123Z","action":%q,"outcome":%q,
			"eventId":"11111111-1111-4111-8111-11111111111%s","requestId":"40a03bdc-b55f-4944-97dd-dc8a43aecae8",
			"subjectId":"qa","clientId":"portal","operationId":"ior0123456789abcdefg","revision":%q,
			"assignmentGeneration":"3","address":%s}]%s}`, action, outcome, suffix, revision, address, next)
	case consoleDiagnosticsAPI + "/resources":
		fmt.Fprintf(w, `{"address":%s,"revision":"7","evaluatedAt":"2026-12-22T12:00:00Z","components":[
			{"componentId":"diagnostic-web","kind":"web","state":"ready","usageStatus":"available","observedAt":"2026-12-22T11:59:59Z",
			"usage":{"cpuMillicores":0,"memoryWorkingSetBytes":18446744073709551615,"podCount":2,
				"sampledFrom":"2026-12-22T11:59:30Z","sampledThrough":"2026-12-22T11:59:58Z"},
			"networkUsage":{"status":"available","receiveBytesPerSecond":0,"transmitBytesPerSecond":2048},
			"blockIoUsage":{"status":"samples_missing"}}]}`, address)
	case consoleDiagnosticsAPI + "/applicationLogs", consoleDiagnosticsAPI + "/buildLogs",
		consoleDiagnosticsAPI + "/databaseLogs", consoleDiagnosticsAPI + "/ingressLogs":
		writeConsoleLogFixture(t, w, r)
	case consoleDiagnosticsAPI + "/metrics":
		writeConsoleHTTPMetricsFixture(t, w, r)
	case ordersPath + "/status":
		now := time.Now().UTC()
		observed, freshUntil := now.Add(-time.Second), now.Add(25*time.Second)
		writeConsoleJSON(t, w, dborderstatus.Status{
			EnvironmentID: consoleEnv, RequestID: consoleDatabaseOrder, Class: consoleDatabaseClass,
			SourceID: source, Revision: 7, Phase: dborderstatus.Ready, Reason: dborderstatus.PostgreSQLReady,
			NextAction: "VerifyApplicationAccess", EvaluatedAt: now, ObservedAt: &observed, FreshUntil: &freshUntil,
		})
	case ordersPath + "/metrics":
		start, end := consoleDiagnosticsWindow(t, r)
		response := dbmetrics.PublicResponse{
			EnvironmentID: consoleEnv, RequestID: consoleDatabaseOrder, SourceID: source,
			Revision: 7, PublicWindow: dbmetrics.PublicWindow{Start: start, End: end},
		}
		for _, metric := range dbmetrics.Metrics() {
			response.Series = append(response.Series, dbmetrics.Series{Metric: metric, Samples: []dbmetrics.Sample{}})
		}
		response.Series[0].Samples = []dbmetrics.Sample{
			{TimestampMillis: start*1000 + 123, Value: 0},
			{TimestampMillis: (end - 60) * 1000, Value: 4096},
		}
		writeConsoleJSON(t, w, response)
	default:
		return false
	}
	return true
}

func consoleDiagnosticsWindow(t *testing.T, r *http.Request) (int64, int64) {
	t.Helper()
	query := r.URL.Query()
	start, startErr := strconv.ParseInt(query.Get("start"), 10, 64)
	end, endErr := strconv.ParseInt(query.Get("end"), 10, 64)
	now := time.Now().Unix()
	if startErr != nil || endErr != nil || end-start != 900 || end > now || end < now-30 {
		t.Errorf("unexpected diagnostic window %q on %s", r.URL.RawQuery, r.URL.Path)
	}
	return start, end
}

func writeConsoleLogFixture(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	start, end := consoleDiagnosticsWindow(t, r)
	query := r.URL.Query()
	if query.Get("limit") != "100" {
		t.Errorf("unexpected diagnostic log limit %q", query.Get("limit"))
	}
	timestamp := time.Unix(end-1, 0).UTC().Format(time.RFC3339)
	var event string
	switch r.URL.Path {
	case consoleDiagnosticsAPI + "/ingressLogs":
		event = fmt.Sprintf(`{"timestamp":%q,"method":"GET","status":502,"durationMs":9,
			"bytesReceived":9007199254740993,"bytesSent":9223372036854775807,"path":%q}`, timestamp, consolePrivateField)
	default:
		message := consoleApplicationLog
		if r.URL.Path == consoleDiagnosticsAPI+"/buildLogs" {
			message = consoleBuildLog
		}
		if r.URL.Path == consoleDiagnosticsAPI+"/databaseLogs" {
			if query.Get("database") != consoleDatabaseOrder {
				t.Errorf("unexpected diagnostic database order %q", query.Get("database"))
			}
			message = consoleDatabaseLog
		}
		event = fmt.Sprintf(`{"timestamp":%q,"podName":"diagnostic-pod","container":"app","stream":"stderr",
			"message":%q,"origin":%q}`, timestamp, message, consolePrivateField)
	}
	fmt.Fprintf(w, `{"start":%d,"end":%d,"limit":100,"events":[%s]}`, start, end, event)
}

func writeConsoleHTTPMetricsFixture(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	start, end := consoleDiagnosticsWindow(t, r)
	metric, step := r.URL.Query().Get("metric"), r.URL.Query().Get("step")
	if step != "60" {
		t.Errorf("unexpected metric step %q", step)
	}
	var coverage string
	var value int
	switch metric {
	case "request-rate":
		coverage = fmt.Sprintf(`[{"start":%d,"end":%d},{"start":%d,"end":%d}]`, start, start+60, start+120, end)
	case "http-5xx-rate":
		coverage = fmt.Sprintf(`[{"start":%d,"end":%d}]`, start, end)
		value = 4
	default:
		t.Errorf("unexpected metric %q", metric)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	fmt.Fprintf(w, `{"metric":%q,"start":%d,"end":%d,"step":60,"samples":[{"timestamp":%d,"value":%d}],"coverage":%s}`,
		metric, start, end, start+60, value, coverage)
}

func writeConsoleJSON(t *testing.T, w http.ResponseWriter, value any) {
	t.Helper()
	if err := json.NewEncoder(w).Encode(value); err != nil {
		t.Errorf("write diagnostic fixture: %v", err)
	}
}

type consoleInProcessTransport struct {
	handler http.Handler
}

func (transport consoleInProcessTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	incoming := httptest.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), r.Body)
	incoming.Header = r.Header.Clone()
	recorder := httptest.NewRecorder()
	transport.handler.ServeHTTP(recorder, incoming)
	response := recorder.Result()
	response.Request = r
	return response, nil
}

func newDiagnosticConsole(t *testing.T) (consoleBrowser, *consoleAuthority) {
	t.Helper()
	const origin = "https://console-diagnostics.test"
	handler, authority := newConsoleHandler(t, origin)
	return newConsoleBrowserClient(t, origin, consoleInProcessTransport{handler}), authority
}

func assertConsoleChecks(t *testing.T, a *consoleAuthority, subject, environment string, relations ...string) {
	t.Helper()
	a.checkMu.Lock()
	got := a.checks
	a.checks = nil
	a.checkMu.Unlock()
	var want []consolePermissionCheck
	for _, relation := range relations {
		want = append(want, consolePermissionCheck{"user:" + subject, "iori_environment:" + environment, relation})
	}
	if !slices.Equal(got, want) {
		t.Fatalf("permission checks = %+v, want %+v", got, want)
	}
}

func assertDiagnosticProjection(t *testing.T, body string, markers ...string) {
	t.Helper()
	for _, marker := range markers {
		if !strings.Contains(body, marker) {
			t.Errorf("diagnostic projection is missing %q in %s", marker, body)
		}
	}
	for _, forbidden := range []string{consolePrivateField, consoleDatabaseSource, consoleOtherSource,
		"environmentId", "accountId", "projectId", "sourceId", "writePrecondition", "databaseOrderTargets"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("diagnostic projection exposed %q", forbidden)
		}
	}
}

func TestInProcessConsoleDiagnosticRoutes(t *testing.T) {
	b, authority := newDiagnosticConsole(t)
	const events = consoleDiagnosticsPath + "/events"
	b.request(t, http.MethodGet, events+"/catalog", "", http.StatusUnauthorized)
	b.login(t, events, "qa")
	for _, tc := range []struct {
		path    string
		checks  []string
		markers []string
	}{
		{"/events", []string{"v_readaudit"}, []string{"ReportStatus", `"next":"` + consoleEventCursor + `"`}},
		{"/resources", []string{"v_readrevisionstatus"}, []string{"diagnostic-web", `"cpuMillicores":0`,
			`"memoryWorkingSetBytes":"18446744073709551615"`, `"receiveBytesPerSecond":0`,
			`"transmitBytesPerSecond":2048`, `"blockIoUsage":{"status":"samples_missing"}`}},
		{"/logs/application", []string{"v_readapplicationlogs"}, []string{"diagnostic-application-log"}},
		{"/logs/build", []string{"v_readbuildlogs"}, []string{consoleBuildLog}},
		{"/logs/ingress", []string{"v_readingresslogs"}, []string{`"method":"GET"`, `"status":"502"`,
			`"bytesReceived":"9007199254740993"`, `"bytesSent":"9223372036854775807"`}},
		{"/metrics/request-rate", []string{"v_readrevisionstatus"}, []string{`"metric":"request-rate"`,
			`"coverageStatus":"partial"`, `"value":0`}},
		{"/metrics/http-5xx-rate", []string{"v_readrevisionstatus"}, []string{`"metric":"http-5xx-rate"`,
			`"coverageStatus":"complete"`, `"value":4`}},
		{"/databases", []string{"v_readenvironment"}, []string{`"requestId":"primary"`, `"class":"postgres-small"`}},
		{"/databases/primary/status", []string{"v_readenvironment", "v_readenvironment"}, []string{`"phase":"Ready"`,
			`"reason":"PostgreSQLReady"`, `"freshForMillis":`}},
		{"/databases/primary/logs", []string{"v_readdatabaselogs"}, []string{consoleDatabaseLog}},
		{"/databases/primary/metrics", []string{"v_readenvironment", "v_readrevisionstatus"}, []string{"cnpg_pg_database_size_bytes",
			"cnpg_pg_stat_database_deadlocks", `"value":0`, `"value":4096`}},
	} {
		t.Run(tc.path, func(t *testing.T) {
			path := consoleDiagnosticsPath + tc.path
			proof := b.proof(t, path)
			if tc.path != "/events" {
				before := authority.calls.Load()
				body := b.request(t, http.MethodGet, path+"/catalog", proof, http.StatusBadRequest, consoleEventCursor)
				if body != "" || authority.calls.Load() != before {
					t.Fatal("a non-event cursor reached the public API")
				}
				assertConsoleChecks(t, authority, "qa", consoleEnv)
			}
			body := b.request(t, http.MethodGet, path+"/catalog", proof, http.StatusOK)
			assertDiagnosticProjection(t, body, tc.markers...)
			assertConsoleChecks(t, authority, "qa", consoleEnv, tc.checks...)
		})
	}
	proof := b.proof(t, events)
	b.request(t, http.MethodGet, events+"/catalog", proof, http.StatusBadRequest, consoleEventCursor, consoleEventCursor)
	assertConsoleChecks(t, authority, "qa", consoleEnv)
	body := b.request(t, http.MethodGet, events+"/catalog", proof, http.StatusOK, consoleEventCursor)
	assertDiagnosticProjection(t, body, "ReplaceSpec")
	if strings.Contains(body, "ReportStatus") || strings.Contains(body, "\"next\"") {
		t.Fatalf("unexpected continuation %s", body)
	}
	assertConsoleChecks(t, authority, "qa", consoleEnv, "v_readaudit")
}

func TestInProcessConsoleDiagnosticSourceAndAccess(t *testing.T) {
	b, authority := newDiagnosticConsole(t)
	const logs = consoleDiagnosticsPath + "/logs/application"
	const foreign = "/console/environments/" + consoleOtherEnv
	b.login(t, logs, "qa")
	logProof := b.proof(t, logs)
	empty := func(path, proof string, status int) {
		t.Helper()
		if body := b.request(t, http.MethodGet, path+"/catalog", proof, status); body != "" {
			t.Fatalf("diagnostic failure disclosed a body for %s", path)
		}
	}

	empty(foreign+"/logs/application", logProof, http.StatusUnauthorized)
	assertConsoleChecks(t, authority, "qa", consoleEnv)
	before := authority.calls.Load()
	empty(foreign+"/logs/application", b.proof(t, foreign+"/logs/application"), http.StatusNotFound)
	assertConsoleChecks(t, authority, "qa", consoleOtherEnv, "v_readapplicationlogs", "v_readenvironment")
	if authority.calls.Load() != before {
		t.Fatal("foreign log request reached the public API")
	}
	empty(foreign+"/databases", b.proof(t, foreign+"/databases"), http.StatusNotFound)
	assertConsoleChecks(t, authority, "qa", consoleOtherEnv, "v_readenvironment")

	for _, action := range []string{"status", "metrics"} {
		path := consoleDiagnosticsPath + "/databases/primary/" + action
		authority.wrongSource.Store(true)
		empty(path, b.proof(t, path), http.StatusServiceUnavailable)
		relation := "v_readenvironment"
		if action == "metrics" {
			relation = "v_readrevisionstatus"
		}
		assertConsoleChecks(t, authority, "qa", consoleEnv, "v_readenvironment", relation)
	}
	authority.wrongSource.Store(false)

	const metrics = consoleDiagnosticsPath + "/metrics/request-rate"
	authority.denyRevisionStatus.Store(true)
	before = authority.calls.Load()
	empty(metrics, b.proof(t, metrics), http.StatusForbidden)
	assertConsoleChecks(t, authority, "qa", consoleEnv, "v_readrevisionstatus", "v_readenvironment")
	if authority.calls.Load() != before {
		t.Fatal("environment visibility alone allowed reading HTTP metrics")
	}
	authority.denyRevisionStatus.Store(false)

	body := b.request(t, http.MethodGet, logs+"/catalog", logProof, http.StatusOK)
	assertDiagnosticProjection(t, body, "diagnostic-application-log")
	assertConsoleChecks(t, authority, "qa", consoleEnv, "v_readapplicationlogs")
	authority.revoked.Store(true)
	before = authority.calls.Load()
	empty(logs, logProof, http.StatusNotFound)
	assertConsoleChecks(t, authority, "qa", consoleEnv, "v_readapplicationlogs", "v_readenvironment")
	if authority.calls.Load() != before {
		t.Fatal("revoked diagnostic read reached the public API")
	}
}

func TestInProcessConsoleDiagnosticDiscardsReadOnUserSwitch(t *testing.T) {
	b, authority := newDiagnosticConsole(t)
	const logs = consoleDiagnosticsPath + "/logs/application"
	b.login(t, logs, "qa")
	proof := b.proof(t, logs)
	authority.blocked.Store(true)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	released := false
	defer func() {
		if !released {
			close(authority.release)
		}
	}()
	done := make(chan error, 1)
	go func() {
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, b.origin+logs+"/catalog", nil)
		if err != nil {
			done <- err
			return
		}
		r.Header.Set(portalroute.ViewHeader, proof)
		response, err := b.client.Do(r)
		if err != nil {
			done <- err
			return
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != http.StatusUnauthorized || len(raw) != 0 {
			done <- fmt.Errorf("stale diagnostic returned HTTP %d and %d bytes (%v)", response.StatusCode, len(raw), err)
			return
		}
		done <- nil
	}()
	select {
	case <-authority.entered:
	case <-ctx.Done():
		t.Fatal("diagnostic read did not reach the public API")
	}
	assertConsoleChecks(t, authority, "qa", consoleEnv, "v_readapplicationlogs")
	b.login(t, "/console", "other")
	close(authority.release)
	released = true
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("diagnostic read did not finish")
	}
	b.request(t, http.MethodGet, logs+"/catalog", proof, http.StatusUnauthorized)
	assertConsoleChecks(t, authority, "other", consoleEnv)
	before := authority.calls.Load()
	b.request(t, http.MethodGet, logs+"/catalog", b.proof(t, logs), http.StatusNotFound)
	assertConsoleChecks(t, authority, "other", consoleEnv, "v_readapplicationlogs", "v_readenvironment")
	if authority.calls.Load() != before {
		t.Fatal("the second user's diagnostic read reached the public API")
	}
}
