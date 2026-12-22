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

	appmetrics "github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/cliportal/portalroute"
	dbmetrics "github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	statsEnv       = "ien-0123456789abcdefg"
	statsEnvPath   = "/iori/v1/environments/" + statsEnv
	statsSource    = "db-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	statsRevision  = 9007199254740993
	statsRequestID = "b16b648f-b10e-4e7a-97ac-ec047aa8140c"
	statsOrigin    = "https://iori.example.test"
)

type statsExchange struct {
	uri, prefer string
	body        string
	status      int
	headers     http.Header
}

type statsRoundTrip func(*http.Request) (*http.Response, error)

func (f statsRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func statsFixture(t *testing.T, exchanges ...statsExchange) (*Handler, context.Context) {
	t.Helper()
	calls := 0
	transport := statsRoundTrip(func(r *http.Request) (*http.Response, error) {
		if calls >= len(exchanges) {
			t.Fatalf("unexpected SDK request %s %s", r.Method, r.URL.RequestURI())
		}
		exchange := exchanges[calls]
		calls++
		wantHeaders := http.Header{"Accept": {"application/json"}, "Authorization": {"Bearer fixture-statistics-bearer"}}
		if exchange.prefer != "" {
			wantHeaders.Set("Prefer", exchange.prefer)
		}
		if r.Method != http.MethodGet || r.URL.Scheme+"://"+r.URL.Host != statsOrigin ||
			r.URL.RequestURI() != exchange.uri || r.Body != nil || !reflect.DeepEqual(r.Header, wantHeaders) {
			t.Fatalf("unexpected SDK request %s %s at exchange %d", r.Method, r.URL.RequestURI(), calls)
		}
		headers := exchange.headers.Clone()
		if headers == nil {
			headers = make(http.Header)
		}
		headers.Set("Content-Type", "application/json")
		headers.Set("X-Request-Id", statsRequestID)
		status := exchange.status
		if status == 0 {
			status = http.StatusOK
		}
		return &http.Response{StatusCode: status, Header: headers, Body: io.NopCloser(strings.NewReader(exchange.body))}, nil
	})
	client, err := ioriclient.NewLocalReader(statsOrigin, revisionRecipient, transport)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if calls != len(exchanges) {
			t.Errorf("SDK requests = %d, want %d", calls, len(exchanges))
		}
	})
	ctx := context.WithValue(t.Context(), revisionRecipientKey{}, ioriclient.Credential{
		Bearer: "fixture-statistics-bearer", SubjectID: "subject", ClientID: "browser",
	})
	return &Handler{revisions: client}, ctx
}

func assertStatsJSON(t *testing.T, view any, want string) {
	t.Helper()
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	decode := func(s string) any {
		var value any
		decoder := json.NewDecoder(strings.NewReader(s))
		decoder.UseNumber()
		if err := decoder.Decode(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	if !reflect.DeepEqual(decode(string(raw)), decode(want)) {
		t.Fatalf("statistics JSON = %s, want %s", raw, want)
	}
}

func TestConsoleStatisticsResources(t *testing.T) {
	const address = `"address":{"environmentId":"` + statsEnv + `","applicationId":"iap-0123456789abcdefg","accountId":"fixture-account","projectId":"fixture-project"},`
	const measured = `{"revision":"9007199254740993","evaluatedAt":"2026-12-22T12:00:00Z","components":[
		{"componentId":"backend","kind":"worker","state":"suspended","usageStatus":"suspended",
		  "networkUsage":{"status":"not_reported"},"blockIoUsage":{"status":"not_reported"}},
		{"componentId":"web","kind":"web","state":"ready","usageStatus":"available","observedAt":"2026-12-22T11:59:59Z",
		 "usage":{"cpuMillicores":0,"memoryWorkingSetBytes":"18446744073709551615","podCount":2,"sampledFrom":"2026-12-22T11:59:30Z","sampledThrough":"2026-12-22T11:59:58Z"},
		 "networkUsage":{"status":"available","receiveBytesPerSecond":0,"transmitBytesPerSecond":2048},
		 "blockIoUsage":{"status":"samples_missing"}}]}`
	const empty = `{"revision":"0","evaluatedAt":"2026-12-22T12:00:00Z","components":[]}`
	wire := func(view string) string {
		view = strings.Replace(view, `"18446744073709551615"`, `18446744073709551615`, 1)
		// Remove formatting before omitting legacy I/O fields.
		view = strings.NewReplacer("\n", "", "\t", "", " ", "").Replace(view)
		view = strings.Replace(view, `,"networkUsage":{"status":"not_reported"},"blockIoUsage":{"status":"not_reported"}`, "", 1)
		return "{" + address + view[1:]
	}
	for _, tc := range []struct{ name, body, want string }{
		{"measured and legacy I/O", wire(measured), measured},
		{"no deployment", wire(empty), empty},
		{"wrong environment", strings.Replace(wire(measured), statsEnv, "ien-1123456789abcdefg", 1), ""},
		{"private pod uid", strings.Replace(wire(measured), `"podCount":2`, `"podCount":2,"podUid":"private"`, 1), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler, ctx := statsFixture(t, statsExchange{uri: statsEnvPath + "/resources", prefer: "include=io", body: tc.body})
			view, meta, err := handler.statistics(ctx, portalroute.Route{ID: statsEnv, Scope: "resources"}, time.Now())
			if meta.HTTPStatus != http.StatusOK || meta.RequestID != statsRequestID || (err == nil) != (tc.want != "") {
				t.Fatalf("statistics response metadata %+v, error %v", meta, err)
			}
			if err == nil {
				assertStatsJSON(t, view, tc.want)
			} else if view != nil {
				t.Fatal("rejected workload response returned a view")
			}
		})
	}
}

func TestConsoleStatisticsApplicationMetrics(t *testing.T) {
	now := time.Now()
	start, end := now.Unix()-900, now.Unix()
	zero := fmt.Sprintf(`[{"timestamp":%d,"value":0}]`, start+60)
	partial := fmt.Sprintf(`[{"start":%d,"end":%d},{"start":%d,"end":%d}]`, start, start+60, start+120, end)
	full := fmt.Sprintf(`[{"start":%d,"end":%d}]`, start, end)
	for _, tc := range []struct{ name, metric, samples, coverage, result string }{
		{"legacy empty", appmetrics.RequestRate, "[]", "", "unknown"},
		{"explicit gaps and measured zero", appmetrics.HTTP5xxRate, zero, partial, "partial"},
		{"fully covered", appmetrics.RequestRate, zero, full, "complete"},
		{"sample in gap", appmetrics.RequestRate, fmt.Sprintf(`[{"timestamp":%d,"value":0}]`, start+120), partial, ""},
		{"non-grid sample", appmetrics.HTTP5xxRate, fmt.Sprintf(`[{"timestamp":%d,"value":0}]`, start+30), "", ""},
		{"private label", appmetrics.RequestRate, strings.Replace(zero, `"value":0`, `"value":0,"podUid":"private"`, 1), "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := fmt.Sprintf(`{"metric":%q,"start":%d,"end":%d,"step":60,"samples":%s`, tc.metric, start, end, tc.samples)
			body, coverage := base, tc.coverage
			if coverage != "" {
				body += `,"coverage":` + coverage
			} else {
				coverage = "[]"
			}
			uri := fmt.Sprintf("%s/metrics?end=%d&metric=%s&start=%d&step=60", statsEnvPath, end, tc.metric, start)
			handler, ctx := statsFixture(t, statsExchange{uri: uri, body: body + "}"})
			view, meta, err := handler.statistics(ctx, portalroute.Route{ID: statsEnv, Scope: "metrics", Metric: tc.metric}, now)
			if meta.HTTPStatus != http.StatusOK || (err == nil) != (tc.result != "") {
				t.Fatalf("statistics response metadata %+v, error %v", meta, err)
			}
			if err == nil {
				want := base + fmt.Sprintf(`,"unit":"requests/s","coverageStatus":%q,"coverage":%s}`, tc.result, coverage)
				assertStatsJSON(t, view, want)
			} else if view != nil {
				t.Fatal("rejected application metrics returned a view")
			}
		})
	}
	handler, ctx := statsFixture(t)
	view, _, err := handler.statistics(ctx, portalroute.Route{ID: statsEnv, Scope: "metrics", Metric: "arbitrary-query"}, now)
	if view != nil || ioriclient.ExitCode(err) != 2 {
		t.Fatalf("unrecognized metric returned %v, error %v", view, err)
	}
}

const statsEnvRecord = `"environment":{"id":"` + statsEnv + `","applicationId":"iap-0123456789abcdefg","accountId":"fixture-account",
	"projectId":"fixture-project","name":"fixture-environment","registration":"confirmed","createdAt":"2026-12-22T12:00:00Z"}`

func statsDatabaseCatalog() string {
	return fmt.Sprintf(`{%s,"specState":"present","writePrecondition":"private-write-precondition",
		"current":{"revision":"%d","normalizationVersion":1,"specDigest":"sha256:%s","createdAt":"2026-12-22T12:00:00Z",
		"spec":{"schemaVersion":"2","components":[{"componentId":"private-component"}],
		"databaseRequests":[{"id":"primary","class":"postgres-small"}]}},
		"databaseOrderTargets":[{"requestId":"primary","sourceId":%q}]}`, statsEnvRecord, statsRevision, strings.Repeat("a", 64), statsSource)
}

func TestConsoleStatisticsDatabaseCatalog(t *testing.T) {
	catalog := statsDatabaseCatalog()
	withoutTargets, _, ok := strings.Cut(catalog, ",\n\t\t\"databaseOrderTargets\":")
	if !ok {
		t.Fatal("fixture has no registration targets")
	}
	for _, tc := range []struct {
		name, body, selection, want string
		err                         error
	}{
		{"list", catalog, "", `{"revision":"9007199254740993","orders":[{"requestId":"primary","class":"postgres-small"}]}`, nil},
		{"absent", `{` + statsEnvRecord + `,"specState":"absent","writePrecondition":"private-write-precondition"}`, "", `{"revision":"0","orders":[]}`, nil},
		{"restricted", `{` + statsEnvRecord + `,"specState":"restricted"}`, "", "", errBrowserDatabaseRestricted},
		{"restricted direct order", `{` + statsEnvRecord + `,"specState":"restricted"}`, "primary", "", errBrowserDatabaseRestricted},
		{"missing", catalog, "missing", "", ioriclient.ErrDatabaseOrderNotFound},
		{"missing targets", withoutTargets + "}", "", "", ioriclient.ErrDatabaseOrderTargets},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler, ctx := statsFixture(t, statsExchange{uri: statsEnvPath, body: tc.body})
			view, _, err := handler.statistics(ctx, portalroute.Route{ID: statsEnv, Scope: "database-status", Database: tc.selection}, time.Now())
			if !errors.Is(err, tc.err) || err != nil && view != nil {
				t.Fatalf("database catalog returned view %v, error %v", view, err)
			}
			if err == nil {
				assertStatsJSON(t, view, tc.want)
			}
		})
	}
}

func TestConsoleStatisticsDatabaseStatus(t *testing.T) {
	now := time.Now().UTC()
	observed, freshUntil := now.Add(-time.Second), now.Add(10*time.Second)
	status := dborderstatus.Status{
		EnvironmentID: statsEnv, RequestID: "primary", Class: "postgres-small", SourceID: statsSource,
		Revision: statsRevision + 1, Phase: dborderstatus.Ready, Reason: dborderstatus.PostgreSQLReady,
		NextAction: "VerifyApplicationAccess", EvaluatedAt: now, ObservedAt: &observed, FreshUntil: &freshUntil,
	}
	statusRaw, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, body string
		now        time.Time
		wantPhase  string
		wantErr    error
	}{
		{"fresh newer revision", string(statusRaw), now, dborderstatus.Ready, nil},
		{"expired by local clock", string(statusRaw), freshUntil, dborderstatus.Unknown, nil},
		{"older revision", strings.Replace(string(statusRaw), "9007199254740994", "9007199254740992", 1), now, "", errStatisticsRevision},
		{"wrong source", strings.Replace(string(statusRaw), statsSource, "db-"+strings.Repeat("b", 64), 1), now, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler, ctx := statsFixture(t,
				statsExchange{uri: statsEnvPath, body: statsDatabaseCatalog()},
				statsExchange{uri: statsEnvPath + "/databaseRequests/primary/status", body: tc.body},
			)
			view, meta, err := handler.statistics(ctx, portalroute.Route{ID: statsEnv, Scope: "database-status", Database: "primary"}, tc.now)
			if meta.HTTPStatus != http.StatusOK || (err == nil) != (tc.wantPhase != "") || tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("status metadata %+v, error %v", meta, err)
			}
			if err != nil {
				if view != nil {
					t.Fatal("rejected database response returned a view")
				}
				return
			}
			got := view.(databaseStatusDisplay)
			want := fmt.Sprintf(`{"requestId":"primary","class":"postgres-small","revision":"9007199254740994","phase":%q,"evaluatedAt":%q`,
				tc.wantPhase, now.Format(time.RFC3339Nano))
			if tc.wantPhase == dborderstatus.Ready {
				if got.FreshForMillis <= 0 || got.FreshForMillis > 10000 {
					t.Fatalf("freshness = %dms, want positive and at most 10s", got.FreshForMillis)
				}
				want += fmt.Sprintf(`,"reason":"PostgreSQLReady","nextAction":"VerifyApplicationAccess","observedAt":%q,"freshUntil":%q,"freshForMillis":%d`,
					observed.Format(time.RFC3339Nano), freshUntil.Format(time.RFC3339Nano), got.FreshForMillis)
			} else {
				want += `,"reason":"OwnerObservationStale","nextAction":"RetryStatus"`
			}
			assertStatsJSON(t, view, want+"}")
		})
	}
	for _, tc := range []struct{ phase, reason, action string }{
		{dborderstatus.Pending, dborderstatus.WaitingForPostgreSQL, "Wait"},
		{dborderstatus.Failed, dborderstatus.ProvisioningFailed, "ContactOperator"},
		{dborderstatus.Unknown, dborderstatus.AssignmentUnavailable, "CheckAssignment"},
	} {
		t.Run(tc.phase, func(t *testing.T) {
			observation := status
			observation.Phase, observation.Reason, observation.NextAction = tc.phase, tc.reason, tc.action
			if tc.phase == dborderstatus.Unknown {
				observation.ObservedAt, observation.FreshUntil = nil, nil
			}
			raw, err := json.Marshal(observation)
			if err != nil {
				t.Fatal(err)
			}
			handler, ctx := statsFixture(t,
				statsExchange{uri: statsEnvPath, body: statsDatabaseCatalog()},
				statsExchange{uri: statsEnvPath + "/databaseRequests/primary/status", body: string(raw)})
			view, _, err := handler.statistics(ctx, portalroute.Route{ID: statsEnv, Scope: "database-status", Database: "primary"}, now)
			if err != nil {
				t.Fatal(err)
			}
			got := view.(databaseStatusDisplay)
			fresh := tc.phase != dborderstatus.Unknown
			if got.Phase != tc.phase || got.Reason != tc.reason || got.NextAction != tc.action ||
				(got.ObservedAt != nil) != fresh || (got.FreshUntil != nil) != fresh ||
				(got.FreshForMillis > 0) != fresh || got.FreshForMillis > 10000 {
				t.Fatalf("unexpected public state for %s: %+v", tc.phase, got)
			}
		})
	}
	// Even when the upstream clock leads ours, transit consumes its freshness budget.
	expired := projectDatabaseStatus(status, now.Add(-time.Minute), 10*time.Second)
	if expired.Phase != dborderstatus.Unknown || expired.FreshForMillis != 0 || expired.FreshUntil != nil || expired.ObservedAt != nil {
		t.Fatalf("exchange overran the freshness budget: %+v", expired)
	}
	distantFuture := now.AddDate(400, 0, 0)
	if expired := projectDatabaseStatus(status, distantFuture, time.Millisecond); expired.Phase != dborderstatus.Unknown {
		t.Fatalf("ancient observation became fresh after duration saturation: %+v", expired)
	}
}

func TestConsoleStatisticsDatabaseMetrics(t *testing.T) {
	now := time.Now()
	start, end := now.Unix()-900, now.Unix()
	uri := fmt.Sprintf("%s/databaseRequests/primary/metrics?end=%d&start=%d", statsEnvPath, end, start)
	response := dbmetrics.PublicResponse{
		EnvironmentID: statsEnv, RequestID: "primary", SourceID: statsSource, Revision: statsRevision,
		PublicWindow: dbmetrics.PublicWindow{Start: start, End: end},
	}
	for _, metric := range dbmetrics.Metrics() {
		response.Series = append(response.Series, dbmetrics.Series{Metric: metric, Samples: []dbmetrics.Sample{}})
	}
	response.Series[0].Samples = []dbmetrics.Sample{{TimestampMillis: start*1000 + 123, Value: 0}}
	raw, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, body string }{
		{"valid", string(raw)},
		{"older revision", strings.Replace(string(raw), "9007199254740993", "9007199254740992", 1)},
		{"wrong source", strings.Replace(string(raw), statsSource, "db-"+strings.Repeat("b", 64), 1)},
		{"private uid", strings.Replace(string(raw), `"value":0`, `"value":0,"podUid":"private"`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler, ctx := statsFixture(t, statsExchange{uri: statsEnvPath, body: statsDatabaseCatalog()}, statsExchange{uri: uri, body: tc.body})
			view, meta, err := handler.statistics(ctx, portalroute.Route{ID: statsEnv, Scope: "database-metrics", Database: "primary"}, now)
			if meta.HTTPStatus != http.StatusOK || (err == nil) != (tc.name == "valid") {
				t.Fatalf("database metrics metadata %+v, error %v", meta, err)
			}
			if err != nil {
				if view != nil || tc.name == "older revision" && !errors.Is(err, errStatisticsRevision) {
					t.Fatalf("rejected database response returned a view %v, error %v", view, err)
				}
				return
			}
			want := fmt.Sprintf(`{"revision":"9007199254740993","start":%d,"end":%d,"series":[
				{"metric":"cnpg_pg_database_size_bytes","unit":"bytes","samples":[{"timestampMillis":%d,"value":0}]},
				{"metric":"cnpg_pg_stat_database_xact_commit","unit":"transactions","samples":[]},
				{"metric":"cnpg_pg_stat_database_xact_rollback","unit":"transactions","samples":[]},
				{"metric":"cnpg_pg_stat_database_blks_hit","unit":"blocks","samples":[]},
				{"metric":"cnpg_pg_stat_database_blks_read","unit":"blocks","samples":[]},
				{"metric":"cnpg_pg_stat_database_temp_bytes","unit":"bytes","samples":[]},
				{"metric":"cnpg_pg_stat_database_deadlocks","unit":"deadlocks","samples":[]}]}`, start, end, start*1000+123)
			assertStatsJSON(t, view, want)
		})
	}
}

func TestConsoleStatisticsPropagatesDatabaseRetry(t *testing.T) {
	handler, ctx := statsFixture(t,
		statsExchange{uri: statsEnvPath, body: statsDatabaseCatalog()},
		statsExchange{
			uri: statsEnvPath + "/databaseRequests/primary/status", status: http.StatusServiceUnavailable,
			headers: http.Header{"Retry-After": {"9"}},
			body: `{"code":14,"message":"private backend address","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo",
			   "domain":"iori.kacho.cloud","reason":"DEPENDENCY_UNAVAILABLE","metadata":{"retryable":"true","nextAction":"retry_same_request"}}]}`,
		},
	)
	view, meta, err := handler.statistics(ctx, portalroute.Route{ID: statsEnv, Scope: "database-status", Database: "primary"}, time.Now())
	var remote *ioriclient.APIError
	if view != nil || !errors.As(err, &remote) || !remote.Retryable || strings.Contains(err.Error(), "private") ||
		meta.HTTPStatus != http.StatusServiceUnavailable || meta.RetryAfter != 9*time.Second || meta.RequestID != statsRequestID {
		t.Fatalf("retry view %v, metadata %+v, error %v", view, meta, err)
	}
}
