// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package observationcollector attributes Envoy access records and projects
// confirmed workload log bindings to the Vector process in the same Pod.
package observationcollector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/netutil"

	"github.com/PRO-Robotech/corelib/httpbody"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
)

const (
	listenAddress = "127.0.0.1:8787"
	logsEndpoint  = "http://vlsingle-iori-observability.prt-observability.svc:9428/insert/jsonline" +
		"?_msg_field=message&_time_field=timestamp&_stream_fields=cluster_id,account_id,project_id,application_id,environment_id,source"
	metricsEndpoint = "http://vmsingle-iori-observability.prt-observability.svc:8428/api/v1/import/prometheus"
	logsContentType = "application/x-ndjson"
	maxBatchBytes   = 256 << 10
	maxBatchEvents  = 128
	maxLogWriters   = 8
	writeTimeout    = 4 * time.Second
)

type collector struct {
	read  func() (*observationregistry.Registry, error)
	sinks sinks
	clock func() time.Time

	// A saturated collector rejects a whole batch before doing any work on it.
	ingest chan struct{}
	// Order registry reads with metric mutations. An older flush snapshot
	// must never retire an observation already accepted by a newer snapshot.
	snapshotMu sync.Mutex
	waiting    []incomingEvent
	counters   counterStore
	dropped    struct {
		invalid, unbound, logs, metrics atomic.Uint64
	}
}

type sinks struct {
	client             *http.Client
	logsURL, metricURL string
}

func newHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext:        (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
			DisableCompression: true, MaxResponseHeaderBytes: 8 << 10,
			MaxIdleConns: maxLogWriters + 1, MaxIdleConnsPerHost: maxLogWriters,
			IdleConnTimeout: 30 * time.Second,
		},
		Timeout: writeTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Run serves the sidecar ingress until ctx is canceled. The reader returns a
// complete immutable registry snapshot, or an error while one is unavailable.
func Run(ctx context.Context, read func() (*observationregistry.Registry, error)) error {
	if ctx == nil || read == nil {
		return errors.New("observation collector requires context and a registry reader")
	}
	listener, err := net.Listen("tcp4", listenAddress)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	client := newHTTPClient()
	defer client.CloseIdleConnections()
	c := newCollector(read, sinks{client: client, logsURL: logsEndpoint, metricURL: metricsEndpoint})
	server := &http.Server{
		Handler: c, MaxHeaderBytes: 8 << 10,
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 4 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 20 * time.Second,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	defer server.Close()
	var background sync.WaitGroup
	background.Go(func() { c.runMetrics(ctx) })
	background.Go(func() { c.runWorkloadUsage(ctx) })
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	err = server.Serve(netutil.LimitListener(listener, 16))
	cancel()
	background.Wait()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func newCollector(read func() (*observationregistry.Registry, error), sinks sinks) *collector {
	return &collector{
		read: read, sinks: sinks, clock: time.Now, ingest: make(chan struct{}, 1),
		counters: counterStore{entries: make(map[metricKey]*cohort), limit: maxMetricCohorts},
	}
}

func (c *collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.RequestURI == "/workload-bindings" {
		c.serveWorkloadBindings(w, r)
		return
	}
	if r.RequestURI != "/edge" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if contentType := r.Header.Values("Content-Type"); len(contentType) != 1 ||
		!strings.EqualFold(contentType[0], logsContentType) || len(r.Header.Values("Content-Encoding")) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	if httpbody.Cap(w, r, maxBatchBytes) {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	select {
	case c.ingest <- struct{}{}:
		defer func() { <-c.ingest }()
	default:
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if len(body) == 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	lineCount := bytes.Count(body, []byte{'\n'})
	if body[len(body)-1] != '\n' {
		lineCount++
	}
	if lineCount > maxBatchEvents {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	groups, ready := c.accept(body)
	if !ready {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	// There is no event ID to replay a partially delivered batch safely.
	// After acceptance, count requests and attempt each tenant write once.
	c.writeLogs(r.Context(), groups)
	w.WriteHeader(http.StatusNoContent)
}

func (c *collector) accept(body []byte) (map[observationregistry.Tenant]*logGroup, bool) {
	c.snapshotMu.Lock()
	defer c.snapshotMu.Unlock()

	registry, err := c.read()
	if err != nil || registry == nil {
		return nil, false
	}
	now := c.clock()
	batch := newDelivery()
	for line := range bytes.Lines(body) {
		event, ok := parseEvent(line)
		if !ok {
			c.dropped.invalid.Add(1)
			continue
		}
		route, ok := event.route.lookup(registry)
		if !ok {
			c.deferUnseen(now, registry, event)
			continue
		}
		c.appendVerified(batch, event, route)
	}
	c.dropped.metrics.Add(c.counters.record(now, registry, batch.counters))
	return batch.logs, true
}

type delivery struct {
	logs     map[observationregistry.Tenant]*logGroup
	counters []metricObservation
}

func newDelivery() *delivery {
	return &delivery{logs: make(map[observationregistry.Tenant]*logGroup)}
}

func (c *collector) appendVerified(batch *delivery, event incomingEvent, route observationregistry.Route) {
	entry := event.logEntry(route)
	group := batch.logs[route.Tenant]
	if group == nil {
		group = &logGroup{tenant: route.Tenant}
		batch.logs[route.Tenant] = group
	}
	if err := json.NewEncoder(&group.body).Encode(entry); err != nil {
		c.dropped.logs.Add(1)
	} else {
		group.events++
	}
	batch.counters = append(batch.counters, metricObservation{
		key:   metricKey{scope: entry.scope, instance: entry.Instance},
		route: event.route, statusClass: int(event.status / 100),
	})
}

type logGroup struct {
	tenant observationregistry.Tenant
	body   bytes.Buffer
	events uint64
}

func (c *collector) writeLogs(ctx context.Context, groups map[observationregistry.Tenant]*logGroup) {
	if len(groups) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()

	jobs := make(chan *logGroup, len(groups))
	for _, group := range groups {
		if group.events > 0 {
			jobs <- group
		}
	}
	close(jobs)
	var writers sync.WaitGroup
	for range min(maxLogWriters, len(jobs)) {
		writers.Go(func() {
			for group := range jobs {
				ok := c.sinks.post(ctx, c.sinks.logsURL, logsContentType, bytes.NewReader(group.body.Bytes()), group.tenant)
				if !ok {
					c.dropped.logs.Add(group.events)
				}
			}
		})
	}
	writers.Wait()
}

func (s sinks) post(ctx context.Context, endpoint, contentType string, body io.Reader, tenant observationregistry.Tenant) bool {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return false
	}
	request.Header.Set("Content-Type", contentType)
	if tenant.AccountID != 0 {
		request.Header.Set("AccountID", strconv.FormatUint(uint64(tenant.AccountID), 10))
		request.Header.Set("ProjectID", strconv.FormatUint(uint64(tenant.ProjectID), 10))
	}
	response, err := s.client.Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	return response.StatusCode >= 200 && response.StatusCode < 300
}

func (c *collector) reportDrops() {
	invalid := c.dropped.invalid.Swap(0)
	unbound := c.dropped.unbound.Swap(0)
	logs := c.dropped.logs.Swap(0)
	metrics := c.dropped.metrics.Swap(0)
	if invalid+unbound+logs+metrics > 0 {
		slog.Warn("observation collector dropped data",
			"invalid_events", invalid, "unbound_events", unbound, "failed_log_events", logs, "discarded_metric_events", metrics)
	}
}
