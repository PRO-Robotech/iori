// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeedge

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/routeprobe"
	"github.com/PRO-Robotech/iori/internal/store"
)

const edgeTestHost = "example.com"

var edgeTestBackend = routeledger.Backend{ClusterID: "cluster-a", NamespaceUID: "namespace-a", PodUID: "pod-a"}

type edgeTestLedger struct {
	admitError    error
	completeError error
	afterAdmit    func()
	recoverHTTP   bool
	admitted      atomic.Int32
	completed     atomic.Int32
	stopped       atomic.Int32
	records       chan routeledger.RecordedHTTP
}

func (l *edgeTestLedger) Admit(_ context.Context, scope routeledger.Scope, id string) (routeledger.Claim, error) {
	l.admitted.Add(1)
	if l.admitError != nil {
		return routeledger.Claim{}, l.admitError
	}
	if l.afterAdmit != nil {
		l.afterAdmit()
	}
	return routeledger.Claim{
		Scope: scope, Fence: routeledger.Fence{Generation: 2, Revision: 3}, EdgeVersion: 11,
		RequestID: id, Backend: edgeTestBackend,
	}, nil
}

func (l *edgeTestLedger) Finish(context.Context, routeledger.Scope, routeledger.Claim) error {
	l.stopped.Add(1)
	return nil
}

func (l *edgeTestLedger) CompleteHTTP(_ context.Context, _ routeledger.Scope, claim routeledger.Claim, outcome routeledger.HTTPOutcome) error {
	l.completed.Add(1)
	l.records <- routeledger.RecordedHTTP{Claim: claim, Outcome: outcome}
	return l.completeError
}

func (l *edgeTestLedger) LookupHTTP(context.Context, routeledger.Scope, string) (routeledger.RecordedHTTP, error) {
	if !l.recoverHTTP {
		return routeledger.RecordedHTTP{}, routeledger.ErrUnavailable
	}
	record := <-l.records
	l.records <- record
	return record, nil
}

type edgeTestSandbox struct {
	reply       string
	verifyError error
	opened      atomic.Int32
	verified    atomic.Int32
	writes      atomic.Int32
	requests    chan *http.Request
}

func (s *edgeTestSandbox) Open(ctx context.Context, _ kubeobserve.PodProvenanceQuery) (net.Conn, kubeobserve.RuntimeIdentity, error) {
	s.opened.Add(1)
	client, backend := net.Pipe()
	go func() {
		defer backend.Close()
		deadline, _ := ctx.Deadline()
		_ = backend.SetDeadline(deadline)
		request, err := http.ReadRequest(bufio.NewReader(backend))
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, request.Body)
		_ = request.Body.Close()
		s.writes.Add(1)
		s.requests <- request
		_, _ = io.WriteString(backend, s.reply)
	}()
	return client, kubeobserve.RuntimeIdentity{
		PodUID: "pod-a", NamespaceUID: "namespace-a", SandboxID: strings.Repeat("a", 64),
		ContainerID: strings.Repeat("b", 64), ResourceVersion: "5",
	}, nil
}

func (s *edgeTestSandbox) Verify(context.Context, kubeobserve.PodProvenanceQuery, kubeobserve.RuntimeIdentity) error {
	s.verified.Add(1)
	return s.verifyError
}

func TestIngressDispatchAndCompletion(t *testing.T) {
	const success = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nIori-Request-Id: fake-upstream\r\nIori-Probe-Nonce: fake-upstream\r\n" +
		"Connection: close, X-Private\r\nX-Private: internal\r\nCache-Control: public, max-age=60\r\n\r\nbody"
	const nonce = "bfd2057f-418c-41d8-8521-9716cea4925e"
	const path = "/resource/%D1%82"
	for _, tc := range []struct {
		name             string
		host             string
		sni              string
		body             string
		reply            string
		method           string
		path             string
		nonces           []string
		connection       string
		admitError       error
		resolveError     error
		verifyError      error
		completionError  error
		recoverHTTP      bool
		cancelAdmission  bool
		chunked          bool
		wantStatus       int
		admitted, opened int32
		verified         int32
		completed        int32
		stopped          int32
	}{
		{name: "public HTTPS exact outcome", wantStatus: 200, admitted: 1, opened: 1, verified: 1, completed: 1},
		{name: "probe records canonical path and nonce", method: http.MethodGet, path: path, host: edgeTestHost + ":443",
			nonces: []string{nonce}, wantStatus: 200, admitted: 1, opened: 1, verified: 1, completed: 1},
		{name: "uncertain probe completion exposes no echo", method: http.MethodGet, path: path, nonces: []string{nonce},
			completionError: routeledger.ErrUnavailable, wantStatus: 503, admitted: 1, opened: 1, verified: 1, completed: 1},
		{name: "wrong nonce version", method: http.MethodGet, path: path,
			nonces: []string{"bfd2057f-418c-71d8-8521-9716cea4925e"}, wantStatus: 400},
		{name: "duplicate probe nonce", method: http.MethodGet, path: path, nonces: []string{nonce, nonce}, wantStatus: 400},
		{name: "connection-scoped nonce", method: http.MethodGet, path: path, nonces: []string{nonce}, connection: routeprobe.NonceHeader, wantStatus: 400},
		{name: "POST with nonce", method: http.MethodPost, path: path, nonces: []string{nonce}, wantStatus: 400},
		{name: "GET with nonce and query", method: http.MethodGet, path: path + "?key=a", nonces: []string{nonce}, wantStatus: 400},
		{name: "GET with nonce and empty query", method: http.MethodGet, path: path + "?", nonces: []string{nonce}, wantStatus: 400},
		{name: "GET with nonce and body", method: http.MethodGet, path: path, body: "sample", nonces: []string{nonce}, wantStatus: 400},
		{name: "chunked ingress normalizes and closes connection", body: "sample", chunked: true, wantStatus: 200, admitted: 1, opened: 1, verified: 1, completed: 1},
		{name: "wrong Host", host: "other.example.com", wantStatus: 421},
		{name: "wrong Host port", host: edgeTestHost + ":8443", wantStatus: 421},
		{name: "wrong TLS SNI", sni: "other.example.com", wantStatus: 421},
		{name: "oversized request", body: strings.Repeat("x", 33), wantStatus: 413},
		{name: "uncertain admission opens no stream", admitError: routeledger.ErrUnavailable, wantStatus: 503, admitted: 1},
		{name: "unresolved binding stops before dispatch", resolveError: errors.New("locator unavailable"), wantStatus: 503, admitted: 1, stopped: 1},
		{name: "cancellation after admission stops without success", cancelAdmission: true, wantStatus: 503, admitted: 1, stopped: 1},
		{name: "truncated response stays pending", reply: "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nshort", wantStatus: 502, admitted: 1, opened: 1},
		{name: "runtime changed after body", verifyError: kubeobserve.ErrSandboxIdentity, wantStatus: 502, admitted: 1, opened: 1, verified: 1},
		{name: "uncertain completion exposes no upstream reply", completionError: routeledger.ErrUnavailable, wantStatus: 503, admitted: 1, opened: 1, verified: 1, completed: 1},
		{name: "exact read back recovers lost completion acknowledgement", completionError: routeledger.ErrUnavailable, recoverHTTP: true, wantStatus: 200, admitted: 1, opened: 1, verified: 1, completed: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := tc.reply
			if raw == "" {
				raw = success
			}
			base, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			ledger := &edgeTestLedger{admitError: tc.admitError, completeError: tc.completionError, recoverHTTP: tc.recoverHTTP,
				records: make(chan routeledger.RecordedHTTP, 1)}
			if tc.cancelAdmission {
				ledger.afterAdmit = cancel
			}
			relay := &edgeTestSandbox{reply: raw, verifyError: tc.verifyError, requests: make(chan *http.Request, 1)}
			scope := routeledger.Scope{InstallationID: "install-a", TargetID: "edge-a", RouteID: "route-a", RouteVersion: "v1",
				Address: store.Address{AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021"}}
			handler, err := New(Config{
				Hostname: edgeTestHost, Scope: scope, Ledger: ledger, Timeout: 3 * time.Second,
				RequestLimit: 32, ResponseLimit: 64, MaxConcurrent: 2,
				Resolve: func(_ context.Context, backend routeledger.Backend) (Target, error) {
					return Target{Backend: backend, Pod: kubeobserve.PodProvenanceQuery{UID: "pod-a"}, Relay: relay}, tc.resolveError
				},
			})
			if err != nil {
				t.Fatal(err)
			}

			server := httptest.NewUnstartedServer(handler)
			server.Config.BaseContext = func(net.Listener) context.Context { return base }
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
			server.StartTLS()
			t.Cleanup(server.Close)
			client := server.Client()
			transport := client.Transport.(*http.Transport)
			transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
			}
			sni := tc.sni
			if sni == "" {
				sni = edgeTestHost
			}
			transport.TLSClientConfig.ServerName = sni
			method, requestPath := tc.method, tc.path
			if method == "" {
				method = http.MethodPost
			}
			if requestPath == "" {
				requestPath = "/resource?key=a"
			}
			request, err := http.NewRequestWithContext(t.Context(), method, "https://"+edgeTestHost+requestPath, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if tc.host != "" {
				request.Host = tc.host
			}
			if tc.chunked {
				request.ContentLength = -1
				request.TransferEncoding = []string{"chunked"}
			}
			request.Header.Set(RequestIDHeader, "fake-client")
			for _, nonce := range tc.nonces {
				request.Header.Add(routeprobe.NonceHeader, nonce)
			}
			if tc.connection != "" {
				request.Header.Set("Connection", tc.connection)
			}
			request.Header.Set("X-Forwarded-Host", "spoofed.example.com")
			request.Header.Set("X-Forwarded-Proto", "http")
			reply, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(reply.Body)
			_ = reply.Body.Close()
			if err != nil || reply.StatusCode != tc.wantStatus {
				t.Fatalf("HTTP %d %q, err=%v, want %d", reply.StatusCode, body, err, tc.wantStatus)
			}
			if tc.chunked && !reply.Close {
				t.Fatal("normalized chunked ingress left the connection reusable")
			}
			if ledger.admitted.Load() != tc.admitted || relay.opened.Load() != tc.opened ||
				relay.verified.Load() != tc.verified || ledger.completed.Load() != tc.completed || ledger.stopped.Load() != tc.stopped {
				t.Fatalf("admit/open/verify/complete/stop = %d/%d/%d/%d/%d", ledger.admitted.Load(),
					relay.opened.Load(), relay.verified.Load(), ledger.completed.Load(), ledger.stopped.Load())
			}
			if tc.opened == 1 {
				if relay.writes.Load() != 1 {
					t.Fatalf("physical HTTP writes = %d, want 1", relay.writes.Load())
				}
				upstream := <-relay.requests
				if upstream.Host != edgeTestHost || upstream.RequestURI != requestPath ||
					upstream.ContentLength != int64(len(tc.body)) || len(upstream.TransferEncoding) != 0 ||
					upstream.Header.Get(RequestIDHeader) != "" || upstream.Header.Get(routeprobe.NonceHeader) != "" ||
					upstream.Header.Get("X-Forwarded-Host") != "" ||
					upstream.Header.Get("X-Forwarded-Proto") != "https" {
					t.Fatalf("unexpected dispatch headers or URI: %q %v", upstream.RequestURI, upstream.Header)
				}
			}
			id := reply.Header.Get(RequestIDHeader)
			echo := reply.Header.Values(routeprobe.NonceHeader)
			if tc.wantStatus != 200 {
				if id != "" || len(echo) != 0 || string(body) == "body" {
					t.Fatalf("failed dispatch exposed success evidence: %q, %v, %q", id, echo, body)
				}
				return
			}
			record := <-ledger.records
			if len(tc.nonces) == 0 {
				if len(echo) != 0 || record.Outcome.ProbeNonce != "" || record.Outcome.ProbePath != "" {
					t.Fatalf("ordinary request echoed or recorded probe metadata: %v, %+v", echo, record)
				}
			} else if len(echo) != 1 || echo[0] != nonce || record.Outcome.ProbeNonce != nonce ||
				record.Outcome.ProbePath != requestPath || reply.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("probe echo and durable metadata differ: %v, %+v", reply.Header, record)
			}
			if !regexp.MustCompile("^[0-9a-f-]{36}$").MatchString(id) || id != record.Claim.RequestID ||
				record.Claim.Scope != scope || record.Claim.Backend != edgeTestBackend || record.Claim.EdgeVersion != 11 ||
				record.Outcome.Status != 200 || record.Outcome.CompletedAt.Before(record.Outcome.StartedAt) ||
				string(body) != "body" || reply.Header.Get("X-Private") != "" {
				t.Fatalf("HTTP reply and durable completion differ: %q, %v, %+v", body, reply.Header, record)
			}
		})
	}
}
