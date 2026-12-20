// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationquery

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/ingresslogs"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadusage"
)

var address = store.Address{
	AccountID: "acc-00000000000000001", ProjectID: "prj-00000000000000002",
	ApplicationID: "iap-00000000000000003", EnvironmentID: "ien-00000000000000004",
}

const (
	otherApplication = "iap-00000000000000005"
	otherProject     = "prj-00000000000000006"
	dbClusterUID     = "00000000-0000-4000-8000-000000000007"
	dbDatabaseUID    = "00000000-0000-4000-8000-000000000008"
	dbPodUID         = "00000000-0000-4000-8000-000000000009"
	dbClusterName    = "iori-000000000000000000000000-pg"
	dbPodName        = dbClusterName + "-1"
	registryJSON     = `{"version":1,"tenants":{
		"acc-00000000000000001/iap-00000000000000003":{"project_id":"prj-00000000000000002","account_number":17,"project_number":31},
		"acc-00000000000000001/iap-00000000000000005":{"project_id":"prj-00000000000000006","account_number":17,"project_number":32}
	},"routes":{},"revoked":{}}`
)

func registryReader(t *testing.T) func() (*observationregistry.Registry, error) {
	t.Helper()
	r, err := observationregistry.Decode([]byte(registryJSON))
	if err != nil {
		t.Fatal(err)
	}
	return func() (*observationregistry.Registry, error) { return r, nil }
}

func startProxy(t *testing.T, read func() (*observationregistry.Registry, error), transport http.RoundTripper,
	config *tls.Config,
) string {
	t.Helper()
	return startQueryProxy(t, newQueryServer(newQueryHandler(read, transport), config))
}

func startQueryProxy(t *testing.T, server *http.Server) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() { stopped <- serve(ctx, server, listener) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-stopped:
			if err != nil {
				t.Errorf("proxy shutdown failed: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("proxy failed to shut down")
		}
	})
	return "https://" + listener.Addr().String()
}

func localBackend(t *testing.T, handler http.HandlerFunc) *http.Transport {
	t.Helper()
	backend := httptest.NewServer(handler)
	transport := backendTransport()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		switch address {
		case "vlsingle-iori-observability.prt-observability.svc:9428", "vmsingle-iori-observability.prt-observability.svc:8428":
			return new(net.Dialer).DialContext(ctx, network, backend.Listener.Addr().String())
		default:
			t.Errorf("unexpected dial: %q", address)
			return nil, errors.New("fixture refused address")
		}
	}
	t.Cleanup(backend.Close)
	t.Cleanup(transport.CloseIdleConnections)
	return transport
}

func TestQueryProxyWithIoriClients(t *testing.T) {
	material := newTLSMaterial(t)
	now := time.Now().Unix()
	logQuery := ingresslogs.Query{Start: now - 90, End: now - 1, Limit: 2}
	metricsQuery := appmetrics.Query{Start: now - 300, End: now - 1, Step: 30}
	var logs, metrics atomic.Int32
	transport := localBackend(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != formType || r.ParseForm() != nil {
			t.Error("unexpected upstream method or form")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		const labels = `account_id="acc-00000000000000001",project_id="prj-00000000000000002",application_id="iap-00000000000000003",environment_id="ien-00000000000000004"`
		switch r.URL.RequestURI() {
		case metricsPath:
			const host = "vmsingle-iori-observability.prt-observability.svc:8428"
			count := metrics.Add(1)
			status := ""
			if count == 2 {
				status = `,status_class="5xx"`
			}
			expression := "sum(rate(iori_gateway_http_requests_total{" + labels + status + "}[5m]))"
			if r.Host != host || r.Header.Get("Accept") != "application/json" || r.Header.Get("AccountID") != "" ||
				r.Header.Get("ProjectID") != "" || r.PostForm.Get("query") != expression || r.PostForm.Get("nocache") != "1" ||
				r.PostForm.Get("start") != fmt.Sprint(metricsQuery.Start) || r.PostForm.Get("end") != fmt.Sprint(metricsQuery.End) ||
				r.PostForm.Get("step") != "30" {
				t.Error("upstream metrics request differed from the fixed read")
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			fmt.Fprintf(w, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{},"values":[[%d,"1.25"]]}]}}`, metricsQuery.Start)
		case logsPath:
			const host = "vlsingle-iori-observability.prt-observability.svc:9428"
			count := logs.Add(1)
			addr, projectNumber := address, "31"
			source, database := "envoy_access", ""
			switch count {
			case 2:
				source = string(ingresslogs.BuildLogs)
			case 3:
				source = string(ingresslogs.ApplicationLogs)
			case 4:
				source, database = string(ingresslogs.DatabaseLogs), "primary"
			case 5:
				addr.ProjectID, addr.ApplicationID, projectNumber = otherProject, otherApplication, "32"
			}
			expected := logForm(addr, logQuery, source, database)
			if r.Host != host || r.Header.Get("Accept") != "application/stream+json" || r.Header.Get("AccountID") != "17" ||
				r.Header.Get("ProjectID") != projectNumber || r.Header.Get("X-Iori-Account-Id") != "" ||
				r.Header.Get("X-Iori-Application-Id") != "" || r.PostForm.Encode() != expected.Encode() {
				t.Error("upstream logs request differed from the resolved, fixed read")
			}
			w.Header().Set("Content-Type", "application/stream+json")
			entry := map[string]any{
				"_time": time.Unix(logQuery.Start, 0).UTC().Format(time.RFC3339), "source": source,
				"account_id": addr.AccountID, "project_id": addr.ProjectID,
				"application_id": addr.ApplicationID, "environment_id": addr.EnvironmentID,
			}
			if source == "envoy_access" {
				entry["method"], entry["status"] = "GET", 204
				entry["duration_ms"], entry["bytes_received"], entry["bytes_sent"] = 1, 0, 2
			} else {
				entry["cluster_id"], entry["pod_name"], entry["container"] = "site-a", "workload-1", "runtime"
				entry["stream"], entry["_msg"] = "stdout", "fixture workload message"
				if database != "" {
					entry["database_id"] = database
					entry["cnpg_cluster_uid"], entry["cnpg_database_uid"], entry["pod_uid"] = dbClusterUID, dbDatabaseUID, dbPodUID
					entry["pod_name"], entry["container"] = dbPodName, "postgres"
					entry["severity"], entry["sqlstate"] = "ERROR", "23505"
				}
			}
			if err := json.NewEncoder(w).Encode(entry); err != nil {
				t.Error(err)
			}
		default:
			t.Error("backend received an unknown path")
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	proxy := startProxy(t, registryReader(t), transport, material.config())
	client, err := appmetrics.New(proxy+metricsPath, material.credentials(material.client))
	if err != nil {
		t.Fatal(err)
	}
	for _, metric := range []string{appmetrics.RequestRate, appmetrics.HTTP5xxRate} {
		metricsQueryWithSignal := metricsQuery
		metricsQueryWithSignal.Metric = metric
		samples, err := client.Read(t.Context(), address, metricsQueryWithSignal)
		if err != nil || len(samples) != 1 || samples[0] != (appmetrics.Sample{Timestamp: metricsQuery.Start, Value: 1.25}) {
			t.Fatalf("metrics %s through proxy: %v, %v", metric, samples, err)
		}
	}
	ingress, err := ingresslogs.New(proxy+logsPath, material.credentials(material.client))
	if err != nil {
		t.Fatal(err)
	}
	if events, err := ingress.Read(t.Context(), address, logQuery); err != nil || len(events) != 1 || events[0].Status != 204 {
		t.Fatalf("ingress through proxy: %v, %v", events, err)
	}
	workload, err := ingresslogs.NewWorkload(proxy+logsPath, material.credentials(material.client))
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []ingresslogs.WorkloadSource{ingresslogs.BuildLogs, ingresslogs.ApplicationLogs} {
		events, err := workload.ReadWorkload(t.Context(), address, source, "", logQuery)
		if err != nil || len(events) != 1 || events[0].Message != "fixture workload message" {
			t.Fatalf("workload %s through proxy: %v, %v", source, events, err)
		}
	}
	at := time.Now().UTC()
	db := contract.Ownership{ClusterID: "site-a", ClusterName: dbClusterName, ClusterUID: dbClusterUID,
		DatabaseUID: dbDatabaseUID, PodUID: dbPodUID, PodName: dbPodName, Since: time.Unix(logQuery.Start, 0).UTC(),
		ObservedAt: at, FreshUntil: at.Add(time.Second)}
	if events, err := workload.ReadDatabase(t.Context(), address, "primary", db, logQuery); err != nil ||
		len(events) != 1 || events[0].Message != "ERROR 23505 unique constraint violation" {
		t.Fatalf("database through proxy: %v, %v", events, err)
	}
	other := address
	other.ApplicationID, other.ProjectID = otherApplication, otherProject
	if events, err := ingress.Read(t.Context(), other, logQuery); err != nil || len(events) != 1 {
		t.Fatalf("second project through proxy: %v, %v", events, err)
	}
	if metrics.Load() != 2 || logs.Load() != 5 {
		t.Fatal("upstream did not receive one request per Iori client read")
	}
}

func TestQueryBodyLimitPrecedesAdmission(t *testing.T) {
	for _, endpoint := range []struct {
		path, replyType string
		limit           int64
	}{
		{logsPath, "application/stream+json", maxForm},
		{workloadusage.QueryPath, workloadusage.StreamType, workloadusage.MaxQueryBytes},
	} {
		t.Run(endpoint.path, func(t *testing.T) {
			h := newQueryHandler(func() (*observationregistry.Registry, error) {
				t.Fatal("oversize query reached the registry")
				return nil, nil
			}, nil)
			h.workloadCluster = "iori-kind"
			streamed := httptest.NewRequest(http.MethodPost, endpoint.path,
				strings.NewReader(strings.Repeat("a", int(endpoint.limit)+1)))
			streamed.ContentLength = -1
			streamed.Header.Set("Content-Type", formType)
			streamed.Header.Set("Accept", endpoint.replyType)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, streamed)
			if w.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("streamed body status = %d, want 413", w.Code)
			}

			for range cap(h.slots) {
				h.slots <- struct{}{}
			}
			declared := httptest.NewRequest(http.MethodPost, endpoint.path,
				iotest.ErrReader(errors.New("oversize body read")))
			declared.ContentLength = endpoint.limit + 1
			declared.Header = streamed.Header.Clone()
			w = httptest.NewRecorder()
			h.ServeHTTP(w, declared)
			if w.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("declared body under load status = %d, want 413", w.Code)
			}
		})
	}
}

func TestInvalidQueryNeverReachesBackend(t *testing.T) {
	material := newTLSMaterial(t)
	backend := localBackend(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("unverified query reached backend")
		w.WriteHeader(http.StatusInternalServerError)
	})
	proxy := startProxy(t, registryReader(t), backend, material.config())
	client := rawClient(t, material.credentials(material.client))
	now := time.Now().Unix()
	query := ingresslogs.Query{Start: now - 60, End: now - 1, Limit: 2}

	tests := []struct {
		name   string
		change func(*http.Request, url.Values)
		status int
	}{
		{"method", func(r *http.Request, _ url.Values) { r.Method = http.MethodGet }, http.StatusNotFound},
		{"path", func(r *http.Request, _ url.Values) { r.URL.Path = "/insert/jsonline" }, http.StatusNotFound},
		{"encoded path", func(r *http.Request, _ url.Values) { r.URL.RawPath = "/select/%6cogsql/query" }, http.StatusNotFound},
		{"URL query", func(r *http.Request, _ url.Values) { r.URL.RawQuery = "query=%2A" }, http.StatusNotFound},
		{"media type", func(r *http.Request, _ url.Values) { r.Header.Set("Content-Type", "text/plain") }, http.StatusUnsupportedMediaType},
		{"accept", func(r *http.Request, _ url.Values) { r.Header.Set("Accept", "*/*") }, http.StatusUnsupportedMediaType},
		{"encoding", func(r *http.Request, _ url.Values) { r.Header.Set("Content-Encoding", "gzip") }, http.StatusUnsupportedMediaType},
		{"missing tenant", func(r *http.Request, _ url.Values) { r.Header.Del("X-Iori-Application-Id") }, http.StatusNotFound},
		{"duplicate tenant", func(r *http.Request, _ url.Values) { r.Header.Add("X-Iori-Account-Id", address.AccountID) }, http.StatusNotFound},
		{"foreign tenant", func(r *http.Request, _ url.Values) { r.Header.Set("X-Iori-Application-Id", otherApplication) }, http.StatusNotFound},
		{"wildcard LogsQL", func(_ *http.Request, form url.Values) { form.Set("query", "*") }, http.StatusBadRequest},
		{"append LogsQL", func(_ *http.Request, form url.Values) { form.Set("query", form.Get("query")+" | fields *") }, http.StatusBadRequest},
		{"legacy database LogsQL", func(_ *http.Request, form url.Values) {
			base, _, _ := strings.Cut(form.Get("query"), " | fields ")
			form.Set("query", strings.Replace(base, "envoy_access", string(ingresslogs.DatabaseLogs), 1)+` AND database_id:="primary" | fields _msg`)
		}, http.StatusBadRequest},
		{"duplicate expression", func(_ *http.Request, form url.Values) { form.Add("query", form.Get("query")) }, http.StatusBadRequest},
		{"partial logs", func(_ *http.Request, form url.Values) { form.Set("allow_partial_response", "true") }, http.StatusBadRequest},
		{"unknown parameter", func(_ *http.Request, form url.Values) { form.Set("extra_filters", "*") }, http.StatusBadRequest},
		{"noncanonical time", func(_ *http.Request, form url.Values) {
			form.Set("start", strings.Replace(form.Get("start"), "Z", "+00:00", 1))
		}, http.StatusBadRequest},
		{"out of range", func(_ *http.Request, form url.Values) {
			form.Set("end", time.Unix(now+3600, 0).UTC().Format(time.RFC3339))
		}, http.StatusBadRequest},
		{"overlong", func(_ *http.Request, form url.Values) { form.Set("query", strings.Repeat("x", maxForm)) }, http.StatusRequestEntityTooLarge},
		{"wrong project", func(_ *http.Request, form url.Values) {
			form.Set("query", strings.Replace(form.Get("query"), address.ProjectID, otherProject, 1))
		}, http.StatusNotFound},
		{"invalid application", func(r *http.Request, form url.Values) {
			r.Header.Set("X-Iori-Application-Id", "unknown")
			form.Set("query", strings.Replace(form.Get("query"), address.ApplicationID, "unknown", 1))
		}, http.StatusBadRequest},
		{"unscoped environment", func(_ *http.Request, form url.Values) {
			form.Set("query", strings.Replace(form.Get("query"), address.EnvironmentID, "unknown", 1))
		}, http.StatusBadRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			form := logForm(address, query, "envoy_access", "")
			request := proxyRequest(t, proxy+logsPath, nil)
			test.change(request, form)
			request.Body = io.NopCloser(strings.NewReader(form.Encode()))
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode != test.status {
				t.Fatalf("status %d, want %d", response.StatusCode, test.status)
			}
		})
	}
	metrics := url.Values{
		"query": {"up"}, "start": {fmt.Sprint(now - 60)}, "end": {fmt.Sprint(now - 1)}, "step": {"30"}, "nocache": {"1"},
	}
	request := proxyRequest(t, proxy+metricsPath, metrics)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("noncanonical PromQL status %d", response.StatusCode)
	}
}

func TestQueryRequiresCurrentUnambiguousRegistry(t *testing.T) {
	material := newTLSMaterial(t)
	var snapshot atomic.Value
	// Reserve two identical numeric tenants for the same account.
	ambiguous := strings.Replace(registryJSON, `"project_number":32`, `"project_number":31`, 1)
	snapshot.Store(ambiguous)
	proxy := startProxy(t, func() (*observationregistry.Registry, error) {
		raw := snapshot.Load().(string)
		switch raw {
		case "":
			return nil, nil
		case "uninitialized":
			return &observationregistry.Registry{}, nil
		}
		return observationregistry.Decode([]byte(raw))
	}, localBackend(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/stream+json")
	}), material.config())
	client := rawClient(t, material.credentials(material.client))
	query := ingresslogs.Query{Start: time.Now().Unix() - 60, End: time.Now().Unix(), Limit: 1}
	for _, test := range []struct {
		snapshot string
		status   int
	}{
		{ambiguous, http.StatusServiceUnavailable},
		{"", http.StatusServiceUnavailable},
		{"uninitialized", http.StatusServiceUnavailable},
		{`{"version":1,"tenants":{},"routes":{},"revoked":{}}`, http.StatusOK},
		{registryJSON, http.StatusOK},
		{ambiguous, http.StatusServiceUnavailable},
	} {
		snapshot.Store(test.snapshot)
		response, err := client.Do(proxyRequest(t, proxy+logsPath, logForm(address, query, "envoy_access", "")))
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != test.status {
			t.Fatalf("registry change returned %d, want %d", response.StatusCode, test.status)
		}
	}
}

func TestClientsReadEmptyBeforeEnrollmentWithoutAccessingOtherTenants(t *testing.T) {
	material := newTLSMaterial(t)
	backend := localBackend(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("an unreserved scope or different Project reached the backend")
		w.WriteHeader(http.StatusInternalServerError)
	})
	proxy := startProxy(t, registryReader(t), backend, material.config())
	credentials := material.credentials(material.client)
	metrics, err := appmetrics.New(proxy+metricsPath, credentials)
	if err != nil {
		t.Fatal(err)
	}
	ingress, err := ingresslogs.New(proxy+logsPath, credentials)
	if err != nil {
		t.Fatal(err)
	}
	workload, err := ingresslogs.NewWorkload(proxy+logsPath, credentials)
	if err != nil {
		t.Fatal(err)
	}

	unreserved := address
	unreserved.ApplicationID = "iap-00000000000000009"
	wrongProject := address
	wrongProject.ProjectID = otherProject
	t.Run("metrics", func(t *testing.T) {
		now := time.Now()
		start := now.Unix() - 7*24*60*60 - 1
		query := appmetrics.Query{Metric: appmetrics.RequestRate, Start: start, End: start + 60, Step: 30}
		if query.Valid(now) {
			t.Fatal("public metrics validation allowed a query past the strict lookback")
		}
		if samples, err := metrics.Read(t.Context(), unreserved, query); err != nil || samples == nil || len(samples) != 0 {
			t.Fatalf("unreserved metrics: %v, %v", samples, err)
		}
		query.Start, query.End = now.Unix()-60, now.Unix()
		if samples, err := metrics.Read(t.Context(), wrongProject, query); !errors.Is(err, appmetrics.ErrUnavailable) || samples != nil {
			t.Fatalf("different Project read metrics: %v, %v", samples, err)
		}
	})
	t.Run("ingress", func(t *testing.T) {
		now := time.Now()
		start := now.Unix() - 24*60*60 - 1
		query := ingresslogs.Query{Start: start, End: start + 60, Limit: 3}
		if query.Valid(now) {
			t.Fatal("public logs validation allowed a query past the strict lookback")
		}
		if events, err := ingress.Read(t.Context(), unreserved, query); err != nil || events == nil || len(events) != 0 {
			t.Fatalf("unreserved ingress: %v, %v", events, err)
		}
		query.Start, query.End = now.Unix()-60, now.Unix()
		if events, err := ingress.Read(t.Context(), wrongProject, query); !errors.Is(err, ingresslogs.ErrUnavailable) || events != nil {
			t.Fatalf("different Project read ingress logs: %v, %v", events, err)
		}
	})
	t.Run("workload", func(t *testing.T) {
		start := time.Now().Unix() - 24*60*60 - 1
		query := ingresslogs.Query{Start: start, End: start + 60, Limit: 3}
		if events, err := workload.ReadWorkload(t.Context(), unreserved, ingresslogs.ApplicationLogs, "", query); err != nil || events == nil || len(events) != 0 {
			t.Fatalf("unreserved workload: %v, %v", events, err)
		}
	})
}

func TestPrivateQueryWindowOnlyAllowsHandoff(t *testing.T) {
	now := time.Unix(1800000000, 0)
	for _, tc := range []struct {
		name     string
		validate func(start, end int64) bool
		lookback int64
		maxRange int64
	}{
		{
			name: "metrics", lookback: 7 * 24 * 60 * 60, maxRange: 24 * 60 * 60,
			validate: func(start, end int64) bool {
				form := url.Values{
					"query": {`sum(rate(iori_gateway_http_requests_total{account_id="acc-00000000000000001",project_id="prj-00000000000000002",application_id="iap-00000000000000003",environment_id="ien-00000000000000004"}[5m]))`},
					"start": {fmt.Sprint(start)}, "end": {fmt.Sprint(end)}, "step": {"60"}, "nocache": {"1"},
				}
				_, maxReply := appmetrics.ValidateQueryForm(form, now)
				return maxReply != 0
			},
		},
		{
			name: "logs", lookback: 24 * 60 * 60, maxRange: 15 * 60,
			validate: func(start, end int64) bool {
				q := ingresslogs.Query{Start: start, End: end, Limit: 1}
				_, maxReply := ingresslogs.ValidateQueryForm(logForm(address, q, "envoy_access", ""), now)
				return maxReply != 0
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			atGrace := now.Unix() - tc.lookback - 2
			if !tc.validate(atGrace, atGrace+tc.maxRange) {
				t.Error("query at the private handoff boundary was rejected")
			}
			if tc.validate(atGrace-1, atGrace-1+tc.maxRange) {
				t.Error("private handoff exceeded two seconds")
			}
			if tc.validate(atGrace, atGrace+tc.maxRange+1) {
				t.Error("private handoff increased the maximum query range")
			}
			if tc.validate(now.Unix()-60, now.Unix()+1) || !tc.validate(now.Unix()-60, now.Unix()) {
				t.Error("private handoff changed the strict upper time bound")
			}
		})
	}
}

func TestQueryIsolatesHeadersRedirectsAndBackendFailures(t *testing.T) {
	material := newTLSMaterial(t)
	var mode atomic.Int32
	query := ingresslogs.Query{Start: time.Now().Unix() - 60, End: time.Now().Unix(), Limit: 1}
	proxy := startProxy(t, registryReader(t), localBackend(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.RequestURI() != logsPath {
			t.Error("proxy followed upstream redirect")
			return
		}
		if r.Header.Get("AccountID") != "17" || r.Header.Get("ProjectID") != "31" {
			t.Error("proxy did not overwrite numeric tenant")
		}
		for _, header := range []string{"Authorization", "Cookie", "X-Iori-Account-Id", "X-Iori-Application-Id", "X-Forwarded-For", "X-Secret"} {
			if r.Header.Get(header) != "" {
				t.Errorf("proxy forwarded caller header %s", header)
			}
		}
		w.Header().Set("Content-Type", "application/stream+json")
		w.Header().Set("Set-Cookie", "upstream-private=1")
		w.Header().Set("X-Secret", "upstream-private")
		switch mode.Load() {
		case 1:
			w.Header().Set("Location", "/redirected")
			w.WriteHeader(http.StatusTemporaryRedirect)
			fmt.Fprint(w, "upstream-private")
		case 2:
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, "upstream-private backend error")
		case 3:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "upstream-private wrong format")
		case 4:
			w.(http.Flusher).Flush() // Omit Content-Length to exercise the read-side cap.
			fmt.Fprint(w, strings.Repeat("x", 128<<10+1))
		case 5:
			w.Header().Set("Content-Length", "500")
			fmt.Fprint(w, "upstream-private incomplete")
		}
	}), material.config())
	client := rawClient(t, material.credentials(material.client))

	for testMode := int32(0); testMode <= 5; testMode++ {
		mode.Store(testMode)
		request := proxyRequest(t, proxy+logsPath, logForm(address, query, "envoy_access", ""))
		for key, val := range map[string]string{
			"Authorization": "private", "Cookie": "client-private=1", "AccountID": "999", "ProjectID": "999",
			"X-Forwarded-For": "private", "X-Secret": "client-private",
		} {
			request.Header.Set(key, val)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(response.Body)
		response.Body.Close()
		expected := http.StatusOK
		if testMode != 0 {
			expected = http.StatusBadGateway
		}
		if err != nil || response.StatusCode != expected || response.Header.Get("Set-Cookie") != "" ||
			response.Header.Get("Location") != "" || response.Header.Get("X-Secret") != "" ||
			strings.Contains(string(data), "upstream-private") {
			t.Fatalf("mode %d returned unsafe or incorrect response: %v, %v", testMode, response.StatusCode, err)
		}
	}
}

func logForm(scope store.Address, q ingresslogs.Query, source, database string) url.Values {
	expression := fmt.Sprintf("source:=%q AND account_id:=%q AND project_id:=%q AND application_id:=%q AND environment_id:=%q",
		source, scope.AccountID, scope.ProjectID, scope.ApplicationID, scope.EnvironmentID)
	if database != "" {
		expression += fmt.Sprintf(` AND database_id:=%q AND cluster_id:="site-a" AND cnpg_cluster_uid:=%q AND cnpg_database_uid:=%q AND pod_uid:=%q AND pod_name:=%q AND container:="postgres" AND stream:="stdout"`,
			database, dbClusterUID, dbDatabaseUID, dbPodUID, dbPodName)
	}
	end := time.Unix(q.End, 0).UTC()
	if source == "envoy_access" {
		expression += " | fields _time, source, account_id, project_id, application_id, environment_id, method, status, duration_ms, bytes_received, bytes_sent"
	} else if source == string(ingresslogs.DatabaseLogs) {
		expression += " | fields _time, source, account_id, project_id, application_id, environment_id, database_id, cluster_id, cnpg_cluster_uid, cnpg_database_uid, pod_uid, pod_name, container, stream, severity, sqlstate"
		end = end.Add(-time.Nanosecond)
	} else {
		expression += " | fields _time, source, cluster_id, account_id, project_id, application_id, environment_id, database_id, pod_name, container, stream, _msg"
	}
	return url.Values{
		"query": {expression}, "start": {time.Unix(q.Start, 0).UTC().Format(time.RFC3339)},
		"end": {end.Format(time.RFC3339Nano)}, "limit": {fmt.Sprint(q.Limit)},
		"timeout": {"1s"}, "allow_partial_response": {"false"},
	}
}

func proxyRequest(t *testing.T, endpoint string, form url.Values) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", formType)
	if request.URL.Path == logsPath {
		request.Header.Set("Accept", "application/stream+json")
		request.Header.Set("X-Iori-Account-Id", address.AccountID)
		request.Header.Set("X-Iori-Application-Id", address.ApplicationID)
	} else {
		request.Header.Set("Accept", "application/json")
	}
	return request
}
