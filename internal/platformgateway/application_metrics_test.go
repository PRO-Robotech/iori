// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	metrics "github.com/PRO-Robotech/iori/internal/appmetrics/contract"
)

const metricsPath = environments + "/" + routeTestEnvironment + "/metrics"

func metricsQueryString(q metrics.Query) string {
	return fmt.Sprintf("metric=%s&start=%d&end=%d&step=%d", q.Metric, q.Start, q.End, q.Step)
}

func TestGatewayBindsMetricsToTheAuthorizedEnvironmentAndWindow(t *testing.T) {
	const object = "iori_environment:" + routeTestEnvironment
	end := time.Now().Unix() - 60
	query := metrics.Query{Metric: metrics.HTTP5xxRate, Start: end - 600, End: end, Step: 30}
	target := metricsPath + "?" + metricsQueryString(query)
	var calls atomic.Int32
	upstreams := proxyUpstreams(t, func(backend Backend, w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if backend != Iori || r.TLS == nil || r.Method != http.MethodGet || r.RequestURI != target ||
			r.Header.Get("Authorization") != "Bearer opaque" || r.ContentLength != 0 ||
			r.Header.Get("AccountID") != "" || r.Header.Get("ProjectID") != "" || r.Header.Get("X-Iori-Gateway-Proof") != "" {
			t.Error("metrics read changed the public query or forwarded caller-supplied authority")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	for _, tc := range []struct {
		name  string
		alter func(*Authorization, *http.Request)
	}{
		{"exact grant", nil},
		{"different environment", func(a *Authorization, _ *http.Request) { a.grant.resource = "iori_environment:ien-00000000000000009" }},
		{"different permission", func(a *Authorization, _ *http.Request) { a.grant.action = "v_readenvironment" }},
		{"deferred decision", func(a *Authorization, _ *http.Request) { a.outcome = decisionDeferred }},
		{"different window", func(a *Authorization, _ *http.Request) { a.target.metrics.Start -= 60 }},
		{"different signal", func(a *Authorization, _ *http.Request) { a.target.metrics.Metric = metrics.RequestRate }},
		{"changed wire query", func(_ *Authorization, r *http.Request) {
			r.URL.RawQuery = strings.Replace(r.URL.RawQuery, "step=30", "step=60", 1)
		}},
		{"changed body", func(_ *Authorization, r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader("x"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth := policyUser()
			auth.allowObject, auth.allow = object, "v_readrevisionstatus"
			policy := &Policy{primary: auth}
			g := testGateway(t, routeTestHosts, upstreams, func(ctx context.Context, route Route, r *http.Request) (Authorization, error) {
				a, err := policy.Authorize(ctx, route, r)
				grant, ok := a.confirmed()
				if err != nil || !ok || grant.target.metrics != query {
					t.Fatal("missing typed Kaname grant for the selected signal and window")
				}
				if tc.alter != nil {
					tc.alter(&a, r)
				}
				return a, err
			})
			r := gatewayTestRequest(http.MethodGet, routeTestHosts.Primary, target, nil)
			r.Body = io.NopCloser(strings.NewReader(""))
			r.Header.Set("Authorization", "Bearer opaque")
			for _, name := range []string{"AccountID", "ProjectID", "X-Iori-Gateway-Proof"} {
				r.Header.Set(name, "caller-supplied")
			}
			before := calls.Load()
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			status, want := http.StatusNoContent, int32(1)
			if tc.alter != nil {
				status, want = http.StatusForbidden, 0
			}
			if got := calls.Load() - before; got != want || w.Code != status || !slices.Equal(auth.queries, []string{object + "#v_readrevisionstatus"}) {
				t.Fatalf("HTTP %d, %d upstream calls and checks %v", w.Code, got, auth.queries)
			}
		})
	}
}

func TestGatewayMetricsVisibilityNeverConfirmsRead(t *testing.T) {
	const object = "iori_environment:" + routeTestEnvironment
	end := time.Now().Unix() - 60
	query := metricsQueryString(metrics.Query{Metric: metrics.RequestRate, Start: end - 300, End: end, Step: 30})
	for _, code := range []int{http.StatusForbidden, http.StatusNotFound} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			var calls atomic.Int32
			upstreams := proxyUpstreams(t, func(backend Backend, w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if backend != Iori || r.Header.Get("Authorization") != "Bearer reader" || r.Header.Get("X-Iori-Gateway-Proof") != "" {
					t.Error("visibility check must reach Iori with the original caller only")
				}
				w.WriteHeader(code)
			})
			auth := policyUser()
			auth.allowObject, auth.allow = object, "v_readenvironment"
			policy := &Policy{primary: auth}
			g := testGateway(t, routeTestHosts, upstreams, func(ctx context.Context, route Route, r *http.Request) (Authorization, error) {
				a, err := policy.Authorize(ctx, route, r)
				if _, ok := a.confirmed(); err != nil || ok || a.outcome != visibilityOnly {
					t.Fatal("environment visibility was treated as metrics permission")
				}
				return a, err
			})
			r := gatewayTestRequest(http.MethodGet, routeTestHosts.Primary, metricsPath+"?"+query, nil)
			r.Header.Set("Authorization", "Bearer reader")
			r.Header.Set("X-Iori-Gateway-Proof", "caller-supplied")
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code != code || calls.Load() != 1 || !slices.Equal(auth.queries, []string{object + "#v_readrevisionstatus", object + "#v_readenvironment"}) {
				t.Fatalf("HTTP %d, %d upstream calls and checks %v", w.Code, calls.Load(), auth.queries)
			}
		})
	}
}

func TestGatewayRejectsInvalidMetricsBeforeAuthorization(t *testing.T) {
	end := time.Now().Unix() - 60
	valid := metricsQueryString(metrics.Query{Metric: metrics.RequestRate, Start: end - 600, End: end, Step: 30})
	upstreams := proxyUpstreams(t, func(Backend, http.ResponseWriter, *http.Request) {
		t.Error("invalid read reached the Iori upstream")
	})
	g := testGateway(t, routeTestHosts, upstreams, func(context.Context, Route, *http.Request) (Authorization, error) {
		t.Fatal("invalid metrics request reached Kaname")
		return Authorization{}, ErrForbidden
	})
	for _, tc := range []struct {
		name, query string
		change      func(*http.Request)
	}{
		{"missing contract", "", nil},
		{"selector", valid + "&query=up", nil},
		{"tenant", valid + "&tenant=4", nil},
		{"route digest", valid + "&route_binding=other", nil},
		{"encoded duplicate", valid + "&st%65p=30", nil},
		{"invalid step", strings.Replace(valid, "step=30", "step=1", 1), nil},
		{"unsupported signal", strings.Replace(valid, metrics.RequestRate, "custom", 1), nil},
		{"expired window", "metric=request-rate&start=1&end=601&step=30", nil},
		{"content encoding", valid, func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }},
		{"chunked", valid, func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }},
		{"undeclared body", valid, func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("x")) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := gatewayTestRequest(http.MethodGet, routeTestHosts.Primary, metricsPath+"?"+tc.query, nil)
			r.Header.Set("Authorization", "Bearer opaque")
			if tc.change != nil {
				tc.change(r)
			}
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("HTTP %d", w.Code)
			}
		})
	}
}
