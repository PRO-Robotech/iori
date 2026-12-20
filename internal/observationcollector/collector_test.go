// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationcollector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
)

func TestIngressWritesOnlyExactScopeAndTenant(t *testing.T) {
	first, second := routeFixture(1), routeFixture(2)
	registry := addRoute(t, observationregistry.New(), first, observationregistry.Tenant{AccountID: 42, ProjectID: 101})
	registry = addRoute(t, registry, second, observationregistry.Tenant{AccountID: 43, ProjectID: 5})
	received := make(chan backendRequest, 3)
	server := backend(t, received, func(*http.Request) int { return http.StatusNoContent })
	var reads int
	c := collectorFixture(t, server, func() (*observationregistry.Registry, error) {
		reads++
		return registry, nil
	})
	firstEvent := eventFixture(first)
	secondEvent := strings.ReplaceAll(eventFixture(second), `"status":200`, `"status":"503"`)
	requireStatus(t, c, firstEvent+"\n"+secondEvent+"\n"+firstEvent+"\n", http.StatusNoContent)
	if reads != 1 {
		t.Fatalf("registry reads = %d", reads)
	}

	wantByAccount := map[string]struct {
		route   kubeobserve.ManagedHTTPSAccessLogBinding
		project string
		count   int
		status  json.Number
		class   string
	}{
		"42": {first, "101", 2, "200", "2xx"},
		"43": {second, "5", 1, "503", "5xx"},
	}
	for range 2 {
		got := nextRequest(t, received)
		want, exists := wantByAccount[got.headers.Get("AccountID")]
		if !exists || got.path != "/insert/jsonline" || got.method != http.MethodPost ||
			got.headers.Get("ProjectID") != want.project || got.headers.Get("Cookie") != "" ||
			got.headers.Get("Content-Type") != logsContentType || got.headers.Get("Content-Encoding") != "" {
			t.Fatalf("unexpected log request: %+v", got)
		}
		delete(wantByAccount, got.headers.Get("AccountID"))
		if got.query.Encode() != `_msg_field=message&_stream_fields=cluster_id%2Caccount_id%2Cproject_id%2Capplication_id%2Cenvironment_id%2Csource&_time_field=timestamp` {
			t.Fatalf("unexpected sink query: %s", got.query.Encode())
		}
		wantLog := map[string]any{
			"message": "envoy gateway request", "timestamp": "2026-12-19T10:20:30.123456789Z", "source": "envoy_access",
			"cluster_id": want.route.ClusterID, "account_id": want.route.Address.AccountID,
			"project_id": want.route.Address.ProjectID, "application_id": want.route.Address.ApplicationID,
			"environment_id": want.route.Address.EnvironmentID, "gateway_name": want.route.Gateway.Name,
			"route_name": want.route.HTTPRoute.Name, "route_binding": want.route.Digest, "instance": uidFixture(1),
			"method": "GET", "status": want.status, "status_class": want.class,
			"duration_ms": json.Number("25"), "bytes_received": json.Number("9223372036854775807"), "bytes_sent": json.Number("150"),
		}
		for _, line := range strings.Split(strings.TrimSuffix(got.body, "\n"), "\n") {
			decoder := json.NewDecoder(strings.NewReader(line))
			decoder.UseNumber()
			var entry map[string]any
			if err := decoder.Decode(&entry); err != nil || !maps.Equal(entry, wantLog) {
				t.Fatalf("unexpected log record: %+v (%v)", entry, err)
			}
			want.count--
		}
		if want.count != 0 {
			t.Fatalf("unexpected number of lines: %d", want.count)
		}
	}
	requireNoRequest(t, received)
}

func TestIngressDropsUnknownFieldsAmbiguityAndUnboundRoutes(t *testing.T) {
	binding := routeFixture(1)
	registry := addRoute(t, observationregistry.New(), binding, observationregistry.Tenant{AccountID: 19, ProjectID: 21})
	received := make(chan backendRequest, 20)
	server := backend(t, received, func(*http.Request) int { return http.StatusNoContent })
	c := collectorFixture(t, server, func() (*observationregistry.Registry, error) { return registry, nil })
	valid := eventFixture(binding)
	invalid := []string{
		strings.Replace(valid, `"record":`, `"account_id":"attacker","record":`, 1),
		strings.Replace(valid, `"record":{`, `"record":{"uri":"/private?token=secret",`, 1),
		strings.Replace(valid, `"record":{`, `"record":{"status":500,`, 1),
		strings.Replace(valid, `"pod_uid":`, `"pod_\u0075id":"other","pod_uid":`, 1),
		strings.Replace(valid, `"method":"GET"`, `"message":"GET"`, 1),
		strings.Replace(valid, `"method":"GET"`, `"method":{"secret":true}`, 1),
		strings.Replace(valid, `"method":"GET"`, `"method":"GET secret"`, 1),
		strings.Replace(valid, `"schema":`, `"Schema":`, 1),
		strings.Replace(valid, "access.v2", "access.v1", 1),
		strings.Replace(valid, `"request_start":"1797675630.123456789",`, "", 1),
		strings.Replace(valid, "1797675630.123456789", "1797675630.123", 1),
		strings.Replace(valid, "1797675630.123456789", "1797675640.123456790", 1),
		strings.Replace(valid, "1797675630.123456789", "1797675630x123456789", 1),
		strings.Replace(valid, `"route_resource_count":"1"`, `"route_resource_count":2`, 1),
		strings.Replace(valid, `"route_resource_count":"1"`, `"route_resource_count":1.0`, 1),
		strings.Replace(valid, `"status":200`, `"status":"0200"`, 1),
		strings.Replace(valid, `"status":200`, `"status":2e2`, 1),
		strings.Replace(valid, `"status":200`, `"status":-0`, 1),
		strings.Replace(valid, `"duration_ms":"025"`, `"duration_ms":null`, 1),
		strings.Replace(valid, `9223372036854775807`, `9223372036854775808`, 1),
		strings.Replace(valid, `150`, `-150`, 1),
		strings.Replace(valid, `+00:00`, `-00:00`, 1),
		strings.Replace(valid, uidFixture(1), "00000000-0000-0000-0000-000000000000", 1),
		valid + valid,
		"not a JSON object",
	}
	wrongRoute := []string{
		strings.Replace(valid, binding.Gateway.Namespace, "incorrect-account", 1),
		strings.Replace(valid, binding.Gateway.Name, "incorrect-gateway", 1),
		strings.Replace(valid, `"route_namespace":"`+binding.HTTPRoute.Namespace+`"`, `"route_namespace":"incorrect-namespace"`, 1),
		strings.Replace(valid, binding.HTTPRoute.Name, "incorrect-route", 1),
		strings.Replace(valid, binding.Digest, strings.Repeat("f", 64), 1),
	}
	body := strings.Join(slices.Concat(invalid, wrongRoute, []string{valid}), "\n")
	requireStatus(t, c, body, http.StatusNoContent)
	got := nextRequest(t, received)
	if strings.Count(got.body, "\n") != 1 || strings.Contains(got.body, "secret") || strings.Contains(got.body, "attacker") {
		t.Fatalf("rejected data reached VictoriaLogs: %q", got.body)
	}
	if c.dropped.invalid.Load() != uint64(len(invalid)) || c.dropped.unbound.Load() != uint64(len(wrongRoute)) {
		t.Fatalf("invalid = %d, unbound = %d", c.dropped.invalid.Load(), c.dropped.unbound.Load())
	}
	requireNoRequest(t, received)
}

func TestFramingAndPressureRejectBeforeReadingRegistry(t *testing.T) {
	c := newCollector(func() (*observationregistry.Registry, error) {
		t.Error("rejected request attempted to read registry")
		return nil, errors.New("unexpected registry read")
	}, sinks{})
	for _, test := range []struct {
		name, method, path, body string
		edit                     func(*http.Request)
		status                   int
	}{
		{"query", "POST", "/edge?a", "{}", nil, http.StatusNotFound},
		{"empty query", "POST", "/edge?", "{}", nil, http.StatusNotFound},
		{"encoded path", "POST", "/%65dge", "{}", nil, http.StatusNotFound},
		{"wrong method", "PUT", "/edge", "{}", nil, http.StatusMethodNotAllowed},
		{"empty body", "POST", "/edge", "", nil, http.StatusBadRequest},
		{"wrong type", "POST", "/edge", "{}", func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }, http.StatusUnsupportedMediaType},
		{"duplicate type", "POST", "/edge", "{}", func(r *http.Request) { r.Header.Add("Content-Type", logsContentType) }, http.StatusUnsupportedMediaType},
		{"compressed", "POST", "/edge", "{}", func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, http.StatusUnsupportedMediaType},
		{"too many lines", "POST", "/edge", strings.Repeat("{}\n", maxBatchEvents+1), nil, http.StatusRequestEntityTooLarge},
		{"too many bytes", "POST", "/edge", strings.Repeat("a", maxBatchBytes+1), nil, http.StatusRequestEntityTooLarge},
		{"oversize streamed body", "POST", "/edge", strings.Repeat("a", maxBatchBytes+1), func(r *http.Request) { r.ContentLength = -1 }, http.StatusRequestEntityTooLarge},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(test.method, test.path, strings.NewReader(test.body))
			r.Header.Set("Content-Type", logsContentType)
			if test.edit != nil {
				test.edit(r)
			}
			w := httptest.NewRecorder()
			c.ServeHTTP(w, r)
			if w.Code != test.status {
				t.Fatalf("status = %d, want %d", w.Code, test.status)
			}
		})
	}
	c.ingest <- struct{}{}
	requireStatus(t, c, "{}", http.StatusServiceUnavailable)
	requireStatus(t, c, strings.Repeat("a", maxBatchBytes+1), http.StatusRequestEntityTooLarge)
}

func TestDownstreamPartialFailureDoesNotReplayAcceptedBatch(t *testing.T) {
	first, second := routeFixture(1), routeFixture(2)
	registry := addRoute(t, observationregistry.New(), first, observationregistry.Tenant{AccountID: 42, ProjectID: 101})
	registry = addRoute(t, registry, second, observationregistry.Tenant{AccountID: 43, ProjectID: 5})
	received := make(chan backendRequest, 10)
	server := backend(t, received, func(r *http.Request) int {
		switch r.Header.Get("AccountID") {
		case "42":
			return http.StatusTemporaryRedirect
		case "43":
			return http.StatusNoContent
		default:
			return http.StatusBadRequest
		}
	})
	c := collectorFixture(t, server, func() (*observationregistry.Registry, error) { return registry, nil })
	requireStatus(t, c, eventFixture(first)+"\n"+eventFixture(second), http.StatusNoContent)
	for range 2 {
		if got := nextRequest(t, received); got.path != "/insert/jsonline" {
			t.Fatalf("unexpected destination: %s", got.path)
		}
	}
	requireNoRequest(t, received)
	if c.dropped.logs.Load() != 1 || len(c.counters.entries) != 2 {
		t.Fatalf("log failures = %d, active metric cohorts = %d", c.dropped.logs.Load(), len(c.counters.entries))
	}
}

func TestExactBatchLimits(t *testing.T) {
	registry := observationregistry.New()
	c := newCollector(func() (*observationregistry.Registry, error) { return registry, nil }, sinks{})
	body := strings.Repeat("{}\n", maxBatchEvents-1)
	body += "{}" + strings.Repeat(" ", maxBatchBytes-len(body)-2)
	requireStatus(t, c, body, http.StatusNoContent)
	if c.dropped.invalid.Load() != maxBatchEvents {
		t.Fatalf("events = %d", c.dropped.invalid.Load())
	}
}

type backendRequest struct {
	method, path, body string
	headers            http.Header
	query              url.Values
}

func backend(t *testing.T, received chan<- backendRequest, status func(*http.Request) int) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error("fixture body read failed")
		}
		received <- backendRequest{r.Method, r.URL.Path, string(body), r.Header.Clone(), r.URL.Query()}
		w.Header().Set("Location", "/unexpected-redirect")
		w.WriteHeader(status(r))
	}))
	t.Cleanup(server.Close)
	return server
}

func collectorFixture(t *testing.T, backend *httptest.Server, read func() (*observationregistry.Registry, error)) *collector {
	t.Helper()
	_, logsPath, _ := strings.Cut(logsEndpoint, ".svc:9428")
	_, metricsPath, _ := strings.Cut(metricsEndpoint, ".svc:8428")
	client := newHTTPClient()
	t.Cleanup(client.CloseIdleConnections)
	return newCollector(read, sinks{client: client, logsURL: backend.URL + logsPath, metricURL: backend.URL + metricsPath})
}

func nextRequest(t *testing.T, received <-chan backendRequest) backendRequest {
	t.Helper()
	select {
	case got := <-received:
		return got
	case <-time.After(time.Second):
		t.Fatal("missing backend request")
		return backendRequest{}
	}
}

func requireNoRequest(t *testing.T, received <-chan backendRequest) {
	t.Helper()
	select {
	case got := <-received:
		t.Fatalf("unexpected backend request: %+v", got)
	default:
	}
}

func requireStatus(t *testing.T, c *collector, body string, status int) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/edge", bytes.NewBufferString(body))
	r.Header.Set("Content-Type", logsContentType)
	r.Header.Set("AccountID", "999")
	r.Header.Set("ProjectID", "998")
	r.Header.Set("Cookie", "private=cookie")
	w := httptest.NewRecorder()
	c.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("HTTP status = %d, want %d", w.Code, status)
	}
}

func eventFixture(binding kubeobserve.ManagedHTTPSAccessLogBinding) string {
	return fmt.Sprintf(`{"timestamp":"2026-12-19T10:20:40.123456789+00:00","pod_uid":%q,"gateway_namespace":%q,"gateway_name":%q,"record":{"schema":"iori.gateway.access.v2","request_start":"1797675630.123456789","route_resource_count":"1","route_kind":"HTTPRoute","route_namespace":%q,"route_name":%q,"route_binding":%q,"method":"GET","status":200,"duration_ms":"025","bytes_received":9223372036854775807,"bytes_sent":150}}`,
		uidFixture(1), binding.Gateway.Namespace, binding.Gateway.Name, binding.HTTPRoute.Namespace, binding.HTTPRoute.Name, binding.Digest)
}

func uidFixture(index int) string {
	return fmt.Sprintf("10000000-0000-4000-8000-%012d", index)
}

func routeFixture(index int) kubeobserve.ManagedHTTPSAccessLogBinding {
	base := index * 10
	suffix := strconv.Itoa(index)
	account := "account-" + suffix
	return kubeobserve.ManagedHTTPSAccessLogBinding{
		Digest: fmt.Sprintf("%064x", index), InstallationID: "installation", ClusterID: "cluster", ComponentID: "web",
		Address: kubeobserve.RouteReferenceAddress{
			AccountID: account, ProjectID: "project-" + suffix,
			ApplicationID: fmt.Sprintf("iap-%017d", index), EnvironmentID: fmt.Sprintf("ien-%017d", index),
		},
		NamespaceUID: uidFixture(base), DeploymentUID: uidFixture(base + 1),
		Gateway:           kubeobserve.RouteReferenceObject{Namespace: account, Name: "gateway-" + suffix, UID: uidFixture(base + 2)},
		HTTPRoute:         kubeobserve.RouteReferenceObject{Namespace: account, Name: "route-" + suffix, UID: uidFixture(base + 3)},
		GatewayGeneration: 1, HTTPRouteGeneration: 1,
		Revision: kubeobserve.ManagedHTTPSRevision{Generation: 1, Revision: 1, TargetsDigest: "sha256:" + strings.Repeat("a", 64)},
	}
}

func addRoute(t *testing.T, registry *observationregistry.Registry, binding kubeobserve.ManagedHTTPSAccessLogBinding, tenant observationregistry.Tenant) *observationregistry.Registry {
	t.Helper()
	next, err := registry.Upsert(binding, tenant)
	if err != nil {
		t.Fatalf("publish route fixture: %v", err)
	}
	return next
}

func TestMetricsUseCumulativeCountsAndStableFirstSamples(t *testing.T) {
	binding := routeFixture(1)
	registry := addRoute(t, observationregistry.New(), binding, observationregistry.Tenant{AccountID: 42, ProjectID: 101})
	received := make(chan backendRequest, 10)
	var metricsRejected atomic.Bool
	metricsRejected.Store(true)
	server := backend(t, received, func(r *http.Request) int {
		if r.URL.Path == "/api/v1/import/prometheus" && !metricsRejected.Load() {
			return http.StatusNoContent
		}
		return http.StatusServiceUnavailable
	})
	var registryUnavailable bool
	c := collectorFixture(t, server, func() (*observationregistry.Registry, error) {
		if registryUnavailable {
			return nil, errors.New("fixture registry problem")
		}
		return registry, nil
	})
	ctx := context.Background()
	start := time.Date(2026, 12, 19, 10, 20, 31, 0, time.UTC)
	now := start
	c.clock = func() time.Time { return now }
	c.flushMetrics(ctx)
	requireNoRequest(t, received)

	registryUnavailable = true
	requireStatus(t, c, eventFixture(binding), http.StatusServiceUnavailable)
	requireNoRequest(t, received)
	registryUnavailable = false
	requireStatus(t, c, eventFixture(binding), http.StatusNoContent)
	_ = nextRequest(t, received) // VictoriaLogs failed independently of metrics.
	now = start.Add(5 * time.Second)
	c.flushMetrics(ctx)
	assertMetrics(t, nextRequest(t, received), binding,
		point{"2xx", 0, start.UnixMilli() - 1}, point{"2xx", 1, now.UnixMilli()},
		point{"5xx", 0, start.UnixMilli() - 1}, point{"5xx", 0, now.UnixMilli()})

	now = now.Add(2 * time.Second)
	serverError := strings.ReplaceAll(eventFixture(binding), `"status":200`, `"status":503`)
	requireStatus(t, c, serverError+"\n"+eventFixture(binding), http.StatusNoContent)
	_ = nextRequest(t, received)

	metricsRejected.Store(false)
	now = start.Add(10 * time.Second)
	c.flushMetrics(ctx)
	assertMetrics(t, nextRequest(t, received), binding,
		point{"2xx", 0, start.UnixMilli() - 1}, point{"2xx", 2, now.UnixMilli()},
		point{"5xx", 0, start.UnixMilli() - 1}, point{"5xx", 1, now.UnixMilli()})

	now = start.Add(15 * time.Second)
	c.flushMetrics(ctx)
	assertMetrics(t, nextRequest(t, received), binding, point{"2xx", 2, now.UnixMilli()}, point{"5xx", 1, now.UnixMilli()})

	registryUnavailable = true
	now = start.Add(20 * time.Second)
	c.flushMetrics(ctx)
	requireNoRequest(t, received)

	registryUnavailable = false
	var err error
	registry, err = registry.Revoke(binding.Digest, binding.HTTPRoute.UID, binding.Revision)
	if err != nil {
		t.Fatal(err)
	}
	requireStatus(t, c, eventFixture(binding), http.StatusNoContent)
	c.flushMetrics(ctx)
	requireNoRequest(t, received)
	if len(c.counters.entries) != 0 {
		t.Fatal("revoked cohort still in memory")
	}
}

type point struct {
	class string
	total int
	at    int64
}

func assertMetrics(t *testing.T, got backendRequest, binding kubeobserve.ManagedHTTPSAccessLogBinding, points ...point) {
	t.Helper()
	if got.path != "/api/v1/import/prometheus" || got.method != http.MethodPost || len(got.query) != 0 ||
		got.headers.Get("AccountID") != "" || got.headers.Get("ProjectID") != "" {
		t.Fatalf("unexpected import request: %+v", got)
	}
	selector := fmt.Sprintf(`iori_gateway_http_requests_total{cluster_id=%q,account_id=%q,project_id=%q,application_id=%q,environment_id=%q,instance=%q`,
		binding.ClusterID, binding.Address.AccountID, binding.Address.ProjectID, binding.Address.ApplicationID, binding.Address.EnvironmentID, uidFixture(1))
	lines := strings.Split(strings.TrimSuffix(got.body, "\n"), "\n")
	var want []string
	for _, point := range points {
		want = append(want, fmt.Sprintf(`%s,status_class=%q} %d %d`, selector, point.class, point.total, point.at))
	}
	slices.Sort(lines)
	slices.Sort(want)
	if !slices.Equal(lines, want) {
		t.Fatalf("import = %v, want %v", lines, want)
	}
}

func TestCounterBoundsAndExpiry(t *testing.T) {
	binding := routeFixture(1)
	registry := addRoute(t, observationregistry.New(), binding, observationregistry.Tenant{AccountID: 42, ProjectID: 101})
	event, ok := parseEvent([]byte(eventFixture(binding)))
	if !ok {
		t.Fatal("invalid fixture")
	}
	route, ok := event.route.lookup(registry)
	if !ok {
		t.Fatal("unbound fixture")
	}
	first := metricObservation{metricKey{scopeOf(route), event.instance}, event.route, 2}
	second := first
	second.key.instance = uidFixture(2)
	store := counterStore{entries: make(map[metricKey]*cohort), limit: 1}
	now := time.Now()
	if discarded := store.record(now, registry, []metricObservation{first, second}); discarded != 1 {
		t.Fatalf("discarded at capacity = %d", discarded)
	}
	if got := store.snapshot(now.Add(metricIdle-time.Millisecond), registry); !strings.Contains(got.body, first.key.instance) || strings.Contains(got.body, second.key.instance) {
		t.Fatalf("unexpected active cohorts: %s", got.body)
	}
	if got := store.snapshot(now.Add(metricIdle), registry); got.body != "" || len(store.entries) != 0 {
		t.Fatalf("expired cohort emitted: %s", got.body)
	}
	if discarded := store.record(now.Add(metricIdle), registry, []metricObservation{second}); discarded != 0 {
		t.Fatalf("capacity unrecovered after idle cohort: %d", discarded)
	}
}
