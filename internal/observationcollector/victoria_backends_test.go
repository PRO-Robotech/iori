// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationcollector

import (
	"bufio"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"

	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/ingresslogs"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	bridgeForm         = "application/x-www-form-urlencoded"
	bridgeAccessFields = "_time, source, account_id, project_id, application_id, environment_id, method, status, duration_ms, bytes_received, bytes_sent"
)

type bridgeLogs struct {
	t       *testing.T
	address store.Address
	query   ingresslogs.Query
	want    map[string]map[string]any

	mu            sync.Mutex
	writes, reads int
	rows          []map[string]string
}

func newBridgeLogs(t *testing.T, address store.Address, query ingresslogs.Query, events []bridgeEvent) *bridgeLogs {
	logs := &bridgeLogs{t: t, address: address, query: query, want: make(map[string]map[string]any)}
	for _, event := range events {
		stamp := event.at.Format(time.RFC3339Nano)
		route := event.route
		logs.want[stamp] = map[string]any{
			"message": "envoy gateway request", "timestamp": stamp, "source": "envoy_access", "cluster_id": route.ClusterID,
			"account_id": route.Address.AccountID, "project_id": route.Address.ProjectID, "application_id": route.Address.ApplicationID,
			"environment_id": route.Address.EnvironmentID, "gateway_name": route.Gateway.Name, "route_name": route.HTTPRoute.Name,
			"route_binding": route.Digest, "instance": event.instance, "method": "GET", "status": json.Number(strconv.FormatInt(event.status, 10)),
			"status_class": fmt.Sprintf("%dxx", event.status/100), "duration_ms": json.Number("25"),
			"bytes_received": json.Number("14"), "bytes_sent": json.Number(strconv.FormatInt(event.sent, 10)),
		}
	}
	return logs
}

func (v *bridgeLogs) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !bridgeRequest(r, bridgeLogsHost) || !bridgeHeader(r, "AccountID", "17") || !bridgeHeader(r, "ProjectID", "31") {
		bridgeBadRequest(v.t, w, "VictoriaLogs request host, method or numeric tenant: %s %s %v", r.Method, r.Host, r.Header)
		return
	}
	switch r.URL.Path {
	case "/insert/jsonline":
		const parameters = "_msg_field=message&_stream_fields=cluster_id%2Caccount_id%2Cproject_id%2Capplication_id%2Cenvironment_id%2Csource&_time_field=timestamp"
		if r.URL.Query().Encode() != parameters || !bridgeHeader(r, "Content-Type", "application/x-ndjson") {
			bridgeBadRequest(v.t, w, "VictoriaLogs insert parameters or media type: %s %v", r.URL, r.Header)
			return
		}
		before := len(v.rows)
		scanner := bufio.NewScanner(r.Body)
		for scanner.Scan() {
			decoder := json.NewDecoder(strings.NewReader(scanner.Text()))
			decoder.UseNumber()
			var row map[string]any
			err := decoder.Decode(&row)
			stamp := fmt.Sprint(row["timestamp"])
			if err != nil || !maps.Equal(row, v.want[stamp]) {
				bridgeBadRequest(v.t, w, "VictoriaLogs NDJSON row = %s, want %+v", scanner.Text(), v.want[stamp])
				return
			}
			delete(v.want, stamp)
			// VictoriaLogs maps the designated timestamp and message to its
			// reserved fields. Its JSON query results encode log fields as strings.
			stored := make(map[string]string, len(row))
			for field, value := range row {
				stored[field] = fmt.Sprint(value)
			}
			delete(stored, "timestamp")
			delete(stored, "message")
			stored["_time"], stored["_msg"] = stamp, fmt.Sprint(row["message"])
			v.rows = append(v.rows, stored)
		}
		if err := scanner.Err(); err != nil {
			bridgeBadRequest(v.t, w, "VictoriaLogs NDJSON reader: %v", err)
			return
		}
		wantCounts := [...]int{2, 1}
		if count := len(v.rows) - before; v.writes >= len(wantCounts) || count != wantCounts[v.writes] {
			bridgeBadRequest(v.t, w, "VictoriaLogs import %d contained %d rows, want counts %v", v.writes+1, count, wantCounts)
			return
		}
		v.writes++
		w.WriteHeader(http.StatusOK)
	case "/select/logsql/query":
		v.reply(w, r)
	default:
		bridgeBadRequest(v.t, w, "unexpected VictoriaLogs path %s", r.URL)
	}
}

func (v *bridgeLogs) reply(w http.ResponseWriter, r *http.Request) {
	const media = "application/stream+json"
	query := fmt.Sprintf(`source:="envoy_access" AND account_id:=%q AND project_id:=%q AND application_id:=%q AND environment_id:=%q | fields %s`,
		v.address.AccountID, v.address.ProjectID, v.address.ApplicationID, v.address.EnvironmentID, bridgeAccessFields)
	form := url.Values{
		"query": {query}, "start": {time.Unix(v.query.Start, 0).UTC().Format(time.RFC3339)},
		"end": {time.Unix(v.query.End, 0).UTC().Format(time.RFC3339)}, "limit": {"5"},
		"timeout": {"1s"}, "allow_partial_response": {"false"},
	}
	if !bridgeQuery(r, media) || r.PostForm.Encode() != form.Encode() {
		bridgeBadRequest(v.t, w, "VictoriaLogs query = %s, want %s", r.PostForm.Encode(), form.Encode())
		return
	}
	v.reads++
	w.Header().Set("Content-Type", media)
	encoder := json.NewEncoder(w)
	for _, row := range v.rows {
		stamp, err := time.Parse(time.RFC3339Nano, row["_time"])
		if err != nil || stamp.Unix() < v.query.Start || stamp.Unix() >= v.query.End ||
			row["source"] != "envoy_access" || row["account_id"] != v.address.AccountID || row["project_id"] != v.address.ProjectID ||
			row["application_id"] != v.address.ApplicationID || row["environment_id"] != v.address.EnvironmentID {
			continue
		}
		result := make(map[string]string)
		for _, field := range strings.Split(bridgeAccessFields, ", ") {
			result[field] = row[field]
		}
		if err := encoder.Encode(result); err != nil {
			v.t.Errorf("VictoriaLogs response: %v", err)
		}
	}
}

func (v *bridgeLogs) verify(t *testing.T, writes, reads, rows int) {
	t.Helper()
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.writes != writes || v.reads != reads || len(v.rows) != rows || len(v.want) != 0 {
		t.Fatalf("VictoriaLogs writes=%d reads=%d rows=%d missing=%v", v.writes, v.reads, len(v.rows), v.want)
	}
}

type bridgeMetricKey struct {
	environment, class string
}

type bridgeMetricPoint struct {
	at    int64
	value float64
}

type bridgeMetrics struct {
	t       *testing.T
	address store.Address
	query   appmetrics.Query
	labels  map[bridgeMetricKey]map[string]string
	want    map[bridgeMetricKey][]bridgeMetricPoint

	mu            sync.Mutex
	writes, reads int
	points        map[bridgeMetricKey][]bridgeMetricPoint
}

func newBridgeMetrics(t *testing.T, address store.Address, query appmetrics.Query, start time.Time,
	allowed, foreign bridgeEvent,
) *bridgeMetrics {
	v := &bridgeMetrics{
		t: t, address: address, query: query, labels: make(map[bridgeMetricKey]map[string]string),
		want: make(map[bridgeMetricKey][]bridgeMetricPoint), points: make(map[bridgeMetricKey][]bridgeMetricPoint),
	}
	baseline := start.UnixMilli() - 1
	first := start.Add(time.Second).UnixMilli()
	second := start.Add(6 * time.Second).UnixMilli()
	for _, cohort := range []struct {
		event       bridgeEvent
		class       string
		first, last float64
	}{{allowed, "2xx", 1, 2}, {allowed, "5xx", 0, 0}, {foreign, "5xx", 1, 1}} {
		addr := cohort.event.route.Address
		key := bridgeMetricKey{addr.EnvironmentID, cohort.class}
		v.labels[key] = map[string]string{
			"cluster_id": cohort.event.route.ClusterID, "account_id": addr.AccountID, "project_id": addr.ProjectID,
			"application_id": addr.ApplicationID, "environment_id": addr.EnvironmentID, "instance": cohort.event.instance,
			"status_class": cohort.class,
		}
		v.want[key] = []bridgeMetricPoint{{baseline, 0}, {first, cohort.first}, {second, cohort.last}}
	}
	return v
}

func (v *bridgeMetrics) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !bridgeRequest(r, bridgeMetricsHost) || r.URL.RawQuery != "" || !bridgeHeader(r, "AccountID", "") || !bridgeHeader(r, "ProjectID", "") {
		bridgeBadRequest(v.t, w, "VictoriaMetrics request host, method or headers: %s %s %v", r.Method, r.Host, r.Header)
		return
	}
	switch r.URL.Path {
	case "/api/v1/import/prometheus":
		v.importPrometheus(w, r)
	case "/api/v1/query_range":
		v.reply(w, r)
	default:
		bridgeBadRequest(v.t, w, "unexpected VictoriaMetrics path %s", r.URL)
	}
}

func (v *bridgeMetrics) importPrometheus(w http.ResponseWriter, r *http.Request) {
	if !bridgeHeader(r, "Content-Type", "text/plain; version=0.0.4") {
		bridgeBadRequest(v.t, w, "VictoriaMetrics import media type: %v", r.Header)
		return
	}
	const name = "iori_gateway_http_requests_total"
	parser := expfmt.NewTextParser(model.LegacyValidation)
	families, err := parser.TextToMetricFamilies(r.Body)
	if err != nil || len(families) != 1 || families[name] == nil {
		bridgeBadRequest(v.t, w, "VictoriaMetrics import family: %v, %v", families, err)
		return
	}
	wantCounts := [...]int{6, 3}
	if count := len(families[name].Metric); v.writes >= len(wantCounts) || count != wantCounts[v.writes] {
		bridgeBadRequest(v.t, w, "VictoriaMetrics import %d contained %d samples, want counts %v", v.writes+1, count, wantCounts)
		return
	}
	for _, sample := range families[name].Metric {
		labels := make(map[string]string, len(sample.Label))
		for _, label := range sample.Label {
			labels[label.GetName()] = label.GetValue()
		}
		key := bridgeMetricKey{labels["environment_id"], labels["status_class"]}
		index := len(v.points[key])
		point := bridgeMetricPoint{sample.GetTimestampMs(), sample.GetUntyped().GetValue()}
		if !maps.Equal(labels, v.labels[key]) || sample.Untyped == nil || index >= len(v.want[key]) || point != v.want[key][index] {
			bridgeBadRequest(v.t, w, "VictoriaMetrics import sample %v %v at index %d, want %v %v",
				labels, point, index, v.labels[key], v.want[key])
			return
		}
		v.points[key] = append(v.points[key], point)
	}
	v.writes++
	w.WriteHeader(http.StatusNoContent)
}

func (v *bridgeMetrics) reply(w http.ResponseWriter, r *http.Request) {
	const media = "application/json"
	labels := fmt.Sprintf(`account_id=%q,project_id=%q,application_id=%q,environment_id=%q`,
		v.address.AccountID, v.address.ProjectID, v.address.ApplicationID, v.address.EnvironmentID)
	expression := func(selector string) string {
		return "sum(rate(iori_gateway_http_requests_total{" + selector + "}[5m]))"
	}
	if !bridgeQuery(r, media) {
		bridgeBadRequest(v.t, w, "VictoriaMetrics query headers: %v", r.Header)
		return
	}
	is5xx := r.PostForm.Get("query") == expression(labels+`,status_class="5xx"`)
	if is5xx {
		labels += `,status_class="5xx"`
	}
	form := url.Values{
		"query": {expression(labels)}, "start": {fmt.Sprint(v.query.Start)}, "end": {fmt.Sprint(v.query.End)},
		"step": {"15"}, "nocache": {"1"},
	}
	if r.PostForm.Encode() != form.Encode() {
		bridgeBadRequest(v.t, w, "VictoriaMetrics query = %s, want %s", r.PostForm.Encode(), form.Encode())
		return
	}
	v.reads++
	values := make([][2]any, 0, v.query.PointCount())
	for at := v.query.Start; at <= v.query.End; at += v.query.Step {
		// The samples in this fixture have no reset, all fit inside the
		// 5-minute lookback, and the result is an unlabeled aggregate.
		var rate float64
		for key, points := range v.points {
			labels := v.labels[key]
			if labels["account_id"] != v.address.AccountID || labels["project_id"] != v.address.ProjectID ||
				labels["application_id"] != v.address.ApplicationID || labels["environment_id"] != v.address.EnvironmentID ||
				(is5xx && labels["status_class"] != "5xx") {
				continue
			}
			if len(points) < 2 || points[0].at <= (at-300)*1000 || points[len(points)-1].at > at*1000 {
				bridgeBadRequest(v.t, w, "VictoriaMetrics points are outside the fixed lookback: %v", points)
				return
			}
			first, last := points[0], points[len(points)-1]
			rate += (last.value - first.value) / (float64(last.at-first.at) / 1000)
		}
		values = append(values, [2]any{at, strconv.FormatFloat(rate, 'g', -1, 64)})
	}
	w.Header().Set("Content-Type", media+"; charset=utf-8")
	data, err := json.Marshal(values)
	if err != nil {
		v.t.Errorf("VictoriaMetrics samples: %v", err)
		return
	}
	_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{},"values":%s}]}}`, data)
}

func (v *bridgeMetrics) verify(t *testing.T, writes, reads, points int) {
	t.Helper()
	v.mu.Lock()
	defer v.mu.Unlock()
	var count int
	for _, values := range v.points {
		count += len(values)
	}
	if v.writes != writes || v.reads != reads || count != points {
		t.Fatalf("VictoriaMetrics writes=%d reads=%d points=%v", v.writes, v.reads, v.points)
	}
}

func bridgeHeader(r *http.Request, name, value string) bool {
	if value == "" {
		return len(r.Header.Values(name)) == 0
	}
	return slices.Equal(r.Header.Values(name), []string{value})
}

func bridgeRequest(r *http.Request, host string) bool {
	if r.Method != http.MethodPost || r.Host != host {
		return false
	}
	for _, header := range []string{"Content-Encoding", "Authorization", "Cookie", "X-Iori-Account-Id", "X-Iori-Application-Id"} {
		if !bridgeHeader(r, header, "") {
			return false
		}
	}
	return true
}

func bridgeQuery(r *http.Request, media string) bool {
	return r.URL.RawQuery == "" && bridgeHeader(r, "Accept", media) &&
		bridgeHeader(r, "Content-Type", bridgeForm) && r.ParseForm() == nil
}

func bridgeBadRequest(t *testing.T, w http.ResponseWriter, format string, args ...any) {
	t.Helper()
	t.Errorf(format, args...)
	w.WriteHeader(http.StatusBadRequest)
}
