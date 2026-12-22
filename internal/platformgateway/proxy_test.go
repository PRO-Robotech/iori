// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	"github.com/google/uuid"
)

type proxyAuthorizerFunc func(context.Context, Route, *http.Request) (Authorization, error)

func (f proxyAuthorizerFunc) Authorize(ctx context.Context, route Route, r *http.Request) (Authorization, error) {
	return f(ctx, route, r)
}

func allowProxyRequest(ctx context.Context, route Route, r *http.Request) (Authorization, error) {
	return Authorization{target: authorizationTargetFor(ctx, route, r), outcome: decisionDeferred}, nil
}

func proxyUpstream(s *httptest.Server) Upstream {
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	return Upstream{Origin: s.URL, TLS: &tls.Config{RootCAs: roots}}
}

func proxyUpstreams(t *testing.T, handle func(Backend, http.ResponseWriter, *http.Request)) map[Backend]Upstream {
	t.Helper()
	upstreams := make(map[Backend]Upstream)
	for _, backend := range []Backend{Iori, Login, Issuer, Catalog} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handle(backend, w, r)
		}))
		t.Cleanup(server.Close)
		upstreams[backend] = proxyUpstream(server)
	}
	return upstreams
}

func testGateway(t *testing.T, hosts Hosts, upstreams map[Backend]Upstream, authorize proxyAuthorizerFunc) *Gateway {
	t.Helper()
	g, err := New(hosts, upstreams, authorize)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.CloseIdleConnections)
	return g
}

func gatewayTestRequest(method, host, target string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, target, body)
	r.Host = host
	return r
}

func TestGatewayScopesCredentialsByOperation(t *testing.T) {
	const (
		body         = `{"client":"workload"}`
		registration = "Bearer synthetic-registration"
		vault        = "Bearer synthetic-vault"
		bearer       = "Bearer synthetic-access"
	)
	enroll := "/iori/v1/applications/" + routeTestApplication + ":enrollWorkloadIdentity"
	discard := environments + "/" + routeTestEnvironment + "?applicationId=" + routeTestApplication + "&expectedRevision=0"
	config := "/iori/v1/configs/" + routeTestConfig
	var called []Route
	upstreams := proxyUpstreams(t, func(backend Backend, w http.ResponseWriter, r *http.Request) {
		if backend != Iori || r.Host != routeTestHosts.Primary || r.TLS.Version < tls.VersionTLS12 {
			t.Error("protected Iori request reached an incorrect upstream")
		}
		if r.Header.Get("Authorization") != bearer {
			t.Error("owner did not receive caller bearer")
		}
		for _, name := range []string{"Cookie", "X-Kacho-Principal-Id", "Grpc-Metadata-Authorization",
			"Forwarded", "X-Forwarded-For", "X-Forwarded-Client-Cert", "X-Real-Ip", "X-Authenticated-User",
			"X-Envoy-External-Address", clientIPHeader, "Proxy-Authorization", revisionViewHeader} {
			if len(r.Header.Values(name)) != 0 || len(r.Trailer.Values(name)) != 0 {
				t.Errorf("downstream received %s", name)
			}
		}
		gotRegistration := r.Header.Get(wirejson.RegistrationAuthorizationHeader)
		gotVault := r.Header.Get(wirejson.VaultAuthorizationHeader)
		gotKey := r.Header.Get(idempotencyHeader)
		switch r.RequestURI {
		case enroll:
			raw, err := io.ReadAll(r.Body)
			if err != nil || string(raw) != body || r.Method != http.MethodPost ||
				r.Header.Get("Content-Type") != "application/json" {
				t.Error("owner did not receive the original approved request body")
			}
			if gotRegistration != registration || gotVault != "" || gotKey != "synthetic-key" {
				t.Error("enrollment received unexpected credentials or idempotency key")
			}
		case config + "?includeValues=true":
			if gotRegistration != "" || gotVault != vault || gotKey != "" {
				t.Error("value read received unexpected credentials or idempotency key")
			}
		case config:
			if gotRegistration != "" || gotVault != "" || gotKey != "" {
				t.Error("metadata read received unrelated credentials")
			}
		case discard:
			if r.Method != http.MethodDelete || r.ContentLength != 0 || gotRegistration != "" || gotVault != "" || gotKey != "synthetic-key" {
				t.Error("environment deletion did not preserve the exact request and original credential")
			}
		default:
			t.Error("request target changed")
		}
		w.Header().Set("Set-Cookie", "synthetic-owner=unrelated; Secure")
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	g := testGateway(t, routeTestHosts, upstreams, func(ctx context.Context, route Route, r *http.Request) (Authorization, error) {
		called = append(called, route)
		if !route.Protected || len(r.Header.Values("X-Kacho-Principal-Id")) != 0 {
			t.Error("authorizer received external identity")
		}
		if r.Method == http.MethodPost {
			raw, err := io.ReadAll(r.Body)
			if err != nil || string(raw) != body {
				t.Error("authorizer failed to receive original request body")
			}
			r.Body.Close()
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}
		return allowProxyRequest(ctx, route, r)
	})
	for _, test := range []struct{ method, target, body, operation string }{
		{http.MethodPost, enroll, body, "ApplicationService_EnrollWorkloadIdentity"},
		{http.MethodGet, config + "?includeValues=true", "", "ConfigService_Get"},
		{http.MethodGet, config, "", "ConfigService_Get"},
		{http.MethodDelete, discard, "", "EnvironmentService_Delete"},
	} {
		r := gatewayTestRequest(test.method, routeTestHosts.Primary, test.target, strings.NewReader(test.body))
		r.Header.Set("Authorization", bearer)
		r.Header.Set(wirejson.RegistrationAuthorizationHeader, registration)
		r.Header.Set(wirejson.VaultAuthorizationHeader, vault)
		r.Header.Set(idempotencyHeader, "synthetic-key")
		r.Header.Set("Content-Type", "application/json")
		for _, name := range []string{"Cookie", "X-Kacho-Principal-Id", "Grpc-Metadata-Authorization",
			"Forwarded", "X-Forwarded-For", "X-Forwarded-Client-Cert", "X-Real-Ip", "X-Authenticated-User",
			"X-Envoy-External-Address", clientIPHeader, "Proxy-Authorization", revisionViewHeader} {
			r.Header.Set(name, "untrusted")
		}
		r.Trailer = http.Header{"X-Kacho-Principal-Id": {"untrusted-trailer"}}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "7" ||
			len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatalf("response status or header policy changed: %d", w.Code)
		}
		if got := called[len(called)-1].Name; got != test.operation {
			t.Errorf("admitted %q, want %q", got, test.operation)
		}
	}
	if len(called) != 4 {
		t.Fatalf("authorizer called %d times, want 4", len(called))
	}
}

func TestGatewayPreservesBrowserAndIssuerContracts(t *testing.T) {
	type exchange struct {
		backend                               Backend
		method, host, target, auth, ip, proof string
		cookies                               bool
	}
	const cookie = "browser=synthetic"
	const basic = "Basic cG9ydGFsOnN5bnRoZXRpYw=="
	const location = "https://login.example.test/callback?code=synthetic"
	const callbackQuery = "/cli/v1/oauth/callback?state=one&code=two%2Bthree"
	tests := []exchange{
		{Login, http.MethodGet, routeTestHosts.Kaname, "/iam/v1/auth/csrf", "", "2001:db8::42", "", true},
		{Issuer, http.MethodGet, routeTestHosts.Kaname, "/iam/v1/authorize?client_id=portal", "", "", "", true},
		{Issuer, http.MethodPost, routeTestHosts.Kaname, "/iam/v1/token", basic, "", "", false},
		{Iori, http.MethodGet, routeTestHosts.Primary, callbackQuery, "", "", "", true},
		{Iori, http.MethodGet, routeTestHosts.Registration, callbackQuery, "", "", "", true},
		{Iori, http.MethodGet, routeTestHosts.Vault, callbackQuery, "", "", "", true},
		{Iori, http.MethodGet, routeTestHosts.Primary, "/environments/" + routeTestEnvironment + "/revisions/7/status",
			"", "", "synthetic-proof", true},
		{Catalog, http.MethodGet, routeTestHosts.Kaname, "/iam/v1/me", "Bearer synthetic-access", "", "", false},
	}
	recorded := make(chan exchange, 1)
	upstreams := proxyUpstreams(t, func(backend Backend, w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(clientIPHeader) != "" || r.Header.Get("X-Forwarded-Host") != "" ||
			r.Header.Get("X-Forwarded-Proto") != "" || r.Header.Get("Forwarded") != "" {
			t.Error("raw gateway or forwarding headers reached a backend")
		}
		if r.Header.Get("Origin") != "https://"+r.Host {
			t.Error("browser origin or original host was removed")
		}
		recorded <- exchange{
			backend, r.Method, r.Host, r.RequestURI, r.Header.Get("Authorization"), r.Header.Get(forwardedForHeader),
			r.Header.Get(revisionViewHeader), r.Header.Get("Cookie") == cookie,
		}
		w.Header().Add("Set-Cookie", "session=synthetic; Path=/; Secure; HttpOnly")
		w.Header().Add("Set-Cookie", "form=synthetic; Path=/; Secure")
		w.Header().Set("Location", location)
		w.WriteHeader(http.StatusSeeOther)
	})
	var authorizations int
	g := testGateway(t, routeTestHosts, upstreams, func(ctx context.Context, route Route, r *http.Request) (Authorization, error) {
		if route.Backend != Catalog {
			t.Errorf("unexpected authorization on %s", route.Name)
		}
		authorizations++
		return allowProxyRequest(ctx, route, r)
	})
	for _, want := range tests {
		r := gatewayTestRequest(want.method, want.host, want.target, nil)
		r.Header.Set("Cookie", cookie)
		r.Header.Set("Origin", "https://"+want.host)
		r.Header.Set("Authorization", "Bearer synthetic-access")
		r.Header.Set(clientIPHeader, "2001:0db8::42")
		r.Header.Set("Forwarded", "for=198.51.100.7")
		r.Header.Set("X-Forwarded-Host", "external.example.test")
		r.Header.Set("X-Forwarded-Proto", "http")
		r.Header.Set(forwardedForHeader, "198.51.100.7")
		r.Header.Set(revisionViewHeader, "synthetic-proof")
		if want.auth == basic {
			r.Header.Set("Authorization", basic)
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != location {
			t.Fatalf("upstream redirect was not returned for %s: %d", want.target, w.Code)
		}
		if got := <-recorded; got != want {
			t.Errorf("exchange contract changed for %s: %+v", want.target, got)
		}
		var wantCookies []string
		if want.cookies {
			wantCookies = []string{"session=synthetic; Path=/; Secure; HttpOnly", "form=synthetic; Path=/; Secure"}
		}
		if !slices.Equal(w.Header().Values("Set-Cookie"), wantCookies) {
			t.Errorf("response cookies changed for %s", want.target)
		}
	}
	if authorizations != 1 {
		t.Errorf("authorizer called %d times, want 1", authorizations)
	}
}

func TestGatewayRejectsUnsafeRequestsBeforeAuthorization(t *testing.T) {
	upstreams := proxyUpstreams(t, func(_ Backend, w http.ResponseWriter, _ *http.Request) {
		t.Error("a rejected request reached an upstream")
		w.WriteHeader(http.StatusInternalServerError)
	})
	g := testGateway(t, routeTestHosts, upstreams, func(context.Context, Route, *http.Request) (Authorization, error) {
		t.Error("an invalid request reached the authorizer")
		return Authorization{}, ErrForbidden
	})
	for _, test := range []struct {
		name, method, host, target string
		header                     http.Header
		code                       int
	}{
		{"CONNECT", http.MethodConnect, routeTestHosts.Primary, "/", nil, 400},
		{"upgrade", http.MethodGet, routeTestHosts.Primary, "/iori/v1/applications", http.Header{"Upgrade": {"websocket"}}, 400},
		{"absolute URL", http.MethodGet, routeTestHosts.Primary, "https://external.example.test/iori/v1/applications", nil, 400},
		{"method override", http.MethodGet, routeTestHosts.Primary, "/iori/v1/applications", http.Header{"X-HTTP-Method-Override": {"POST"}}, 400},
		{"ambiguous query", http.MethodGet, routeTestHosts.Primary, "/iori/v1/applications?a=1;b=2", nil, 400},
		{"unpublished endpoint", http.MethodGet, routeTestHosts.Kaname, "/internal/tokens/introspect", nil, 404},
		{"connection credential", http.MethodGet, routeTestHosts.Kaname, "/iam/v1/me",
			http.Header{"Connection": {"keep-alive, authorization"}, "Authorization": {"Bearer synthetic"}}, 400},
		{"connection content", http.MethodPost, routeTestHosts.Primary, "/iori/v1/applications",
			http.Header{"Connection": {"Content-Length"}, "Authorization": {"Bearer synthetic"}}, 400},
		{"missing bearer", http.MethodGet, routeTestHosts.Kaname, "/iam/v1/me", nil, 401},
		{"duplicate bearer", http.MethodGet, routeTestHosts.Kaname, "/iam/v1/me",
			http.Header{"Authorization": {"Bearer synthetic", "Bearer duplicate"}}, 401},
		{"wrong bearer scheme", http.MethodGet, routeTestHosts.Kaname, "/iam/v1/me",
			http.Header{"Authorization": {"Basic cG9ydGFsOnN5bnRoZXRpYw=="}}, 401},
		{"wrong token scheme", http.MethodPost, routeTestHosts.Kaname, "/iam/v1/token",
			http.Header{"Authorization": {"Bearer synthetic"}}, 400},
		{"missing trusted address", http.MethodGet, routeTestHosts.Kaname, "/iam/v1/auth/csrf",
			http.Header{forwardedForHeader: {"198.51.100.1"}}, 400},
		{"address chain", http.MethodGet, routeTestHosts.Kaname, "/iam/v1/auth/csrf",
			http.Header{clientIPHeader: {"198.51.100.1, 198.51.100.2"}}, 400},
		{"duplicate addresses", http.MethodGet, routeTestHosts.Kaname, "/iam/v1/auth/csrf",
			http.Header{clientIPHeader: {"198.51.100.1", "198.51.100.2"}}, 400},
		{"address and port", http.MethodGet, routeTestHosts.Kaname, "/iam/v1/auth/csrf",
			http.Header{clientIPHeader: {"198.51.100.1:80"}}, 400},
		{"address with zone", http.MethodGet, routeTestHosts.Kaname, "/iam/v1/auth/csrf",
			http.Header{clientIPHeader: {"fe80::1%eth0"}}, 400},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := gatewayTestRequest(test.method, test.host, test.target, nil)
			r.Header = test.header
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code != test.code {
				t.Errorf("status %d, want %d", w.Code, test.code)
			}
		})
	}
}

func TestGatewayFailureContract(t *testing.T) {
	upstreams := proxyUpstreams(t, func(_ Backend, w http.ResponseWriter, _ *http.Request) {
		t.Error("a rejected request reached an upstream")
		w.WriteHeader(http.StatusInternalServerError)
	})
	for _, test := range []struct {
		failure    error
		host, path string
		http, grpc int
		reason     string
		challenge  string
	}{
		{ErrUnauthorized, routeTestHosts.Primary, "/iori/v1/applications", 401, 16, "AUTHN_REQUIRED", `Bearer realm="iori", error="invalid_token"`},
		{ErrForbidden, routeTestHosts.Primary, "/iori/v1/applications", 403, 7, "FORBIDDEN_ACTION", ""},
		{ErrNotFound, routeTestHosts.Primary, "/iori/v1/applications", 404, 5, "TARGET_NOT_FOUND", ""},
		{ErrStepUp, routeTestHosts.Primary, "/iori/v1/applications", 401, 16, "", `Bearer error="insufficient_user_authentication", acr_values="1"`},
		{ErrStepUp, routeTestHosts.Kaname, "/iam/v1/me", 401, 16, "", `Bearer error="insufficient_user_authentication", acr_values="1"`},
		{ErrInvalidRequest, routeTestHosts.Primary, "/iori/v1/applications", 400, 3, "BAD_REQUEST", ""},
		{ErrUnavailable, routeTestHosts.Primary, "/iori/v1/applications", 503, 14, "DEPENDENCY_UNAVAILABLE", ""},
		{errors.New("unknown dependency failure"), routeTestHosts.Primary, "/iori/v1/applications", 503, 14, "DEPENDENCY_UNAVAILABLE", ""},
	} {
		t.Run(test.failure.Error()+"/"+test.host, func(t *testing.T) {
			g := testGateway(t, routeTestHosts, upstreams, func(context.Context, Route, *http.Request) (Authorization, error) {
				return Authorization{}, fmt.Errorf("synthetic secret: %w", test.failure)
			})
			r := gatewayTestRequest(http.MethodGet, test.host, test.path, nil)
			r.Header.Set("Authorization", "Bearer synthetic-access")
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code != test.http || w.Header().Get("WWW-Authenticate") != test.challenge ||
				w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
				t.Fatalf("response status or headers changed: %d", w.Code)
			}
			if _, err := uuid.Parse(w.Header().Get("X-Request-Id")); err != nil {
				t.Error("gateway failure lacks a request ID")
			}
			var body struct {
				Code    int
				Details []struct{ Reason string }
			}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Code != test.grpc ||
				body.Details == nil || strings.Contains(w.Body.String(), "synthetic secret") {
				t.Fatalf("unexpected gateway failure body: %s", w.Body)
			}
			if test.reason != "" && (len(body.Details) != 1 || body.Details[0].Reason != test.reason) {
				t.Fatalf("unexpected gateway failure reason: %s", w.Body)
			}
		})
	}
}

func TestGatewayRejectsInvalidAuthorizationResult(t *testing.T) {
	upstreams := proxyUpstreams(t, func(_ Backend, _ http.ResponseWriter, _ *http.Request) {
		t.Error("invalid admission reached an upstream")
	})
	for _, tc := range []struct {
		name   string
		edit   func(*Authorization, *http.Request) error
		status int
	}{
		{"zero result", func(a *Authorization, _ *http.Request) error { *a = Authorization{}; return nil }, http.StatusForbidden},
		{"unknown outcome", func(a *Authorization, _ *http.Request) error { a.outcome = 99; return nil }, http.StatusForbidden},
		{"missing grant", func(a *Authorization, _ *http.Request) error { a.grant = authorizationGrant{}; return nil }, http.StatusForbidden},
		{"expired grant", func(a *Authorization, _ *http.Request) error { a.grant.expiresAt = time.Unix(1, 0); return nil }, http.StatusForbidden},
		{"missing authentication level", func(a *Authorization, _ *http.Request) error { a.grant.level = 0; return nil }, http.StatusForbidden},
		{"different backend", func(a *Authorization, _ *http.Request) error { a.target.backend = Catalog; return nil }, http.StatusForbidden},
		{"different route", func(a *Authorization, _ *http.Request) error { a.target.route = "ConfigService_Get"; return nil }, http.StatusForbidden},
		{"different method", func(a *Authorization, _ *http.Request) error { a.target.method = http.MethodPatch; return nil }, http.StatusForbidden},
		{"different path", func(a *Authorization, _ *http.Request) error { a.target.path = configs; return nil }, http.StatusForbidden},
		{"changed query", func(_ *Authorization, r *http.Request) error { r.URL.RawQuery = "projectId=other"; return nil }, http.StatusForbidden},
		{"error with result", func(_ *Authorization, _ *http.Request) error { return ErrUnavailable }, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := policyUser()
			a.allow = "viewer"
			p := &Policy{primary: a}
			g := testGateway(t, routeTestHosts, upstreams, func(ctx context.Context, route Route, r *http.Request) (Authorization, error) {
				admission, err := p.Authorize(ctx, route, r)
				if _, confirmed := admission.confirmed(); err != nil || !confirmed {
					t.Fatalf("fixture requires an exact grant: %v", err)
				}
				err = tc.edit(&admission, r)
				return admission, err
			})
			r := gatewayTestRequest(http.MethodGet, routeTestHosts.Primary, applications+"?projectId=original", nil)
			r.Header.Set("Authorization", "Bearer original")
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("gateway status = %d, want %d", w.Code, tc.status)
			}
		})
	}
}

func TestGatewayRejectsAuthorizationFromEarlierRequest(t *testing.T) {
	var forwarded atomic.Int32
	upstreams := proxyUpstreams(t, func(_ Backend, w http.ResponseWriter, _ *http.Request) {
		forwarded.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	a := policyUser()
	a.allow = "editor"
	p := &Policy{primary: a}
	var previous Authorization
	g := testGateway(t, routeTestHosts, upstreams, func(ctx context.Context, route Route, r *http.Request) (Authorization, error) {
		if previous != (Authorization{}) {
			return previous, nil
		}
		var err error
		previous, err = p.Authorize(ctx, route, r)
		return previous, err
	})
	for _, tc := range []struct {
		bearer, body string
		status       int
	}{
		{"first", `{"projectId":"first"}`, http.StatusNoContent},
		{"second", `{"projectId":"second"}`, http.StatusForbidden},
	} {
		r := gatewayTestRequest(http.MethodPost, routeTestHosts.Primary, applications, strings.NewReader(tc.body))
		r.Header.Set("Authorization", "Bearer "+tc.bearer)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("gateway status = %d, want %d", w.Code, tc.status)
		}
	}
	if forwarded.Load() != 1 {
		t.Fatalf("upstream received %d requests, want 1", forwarded.Load())
	}
}

func TestGatewayUnavailableReadIsRetriedByIoriClient(t *testing.T) {
	var calls atomic.Int32
	upstreams := proxyUpstreams(t, func(backend Backend, w http.ResponseWriter, r *http.Request) {
		if backend != Iori || r.URL.Path != "/iori/v1/configs" ||
			r.URL.Query().Get("environmentId") != routeTestEnvironment || r.Header.Get("Authorization") != "Bearer synthetic-access" {
			t.Error("retry changed caller or request")
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"configs":[]}`)
	})
	front := httptest.NewUnstartedServer(nil)
	hosts := routeTestHosts
	hosts.Primary = front.Listener.Addr().String()
	front.Config.Handler = testGateway(t, hosts, upstreams, func(ctx context.Context, route Route, r *http.Request) (Authorization, error) {
		if calls.Add(1) == 1 {
			return Authorization{}, ErrUnavailable
		}
		return allowProxyRequest(ctx, route, r)
	})
	front.StartTLS()
	t.Cleanup(front.Close)

	client, err := ioriclient.New(ioriclient.Config{
		Origin: front.URL, Roots: proxyUpstream(front).TLS.RootCAs, RetryRateLimitedReads: true,
		RequestTimeout: 2 * time.Second,
		Credentials: func(context.Context) (ioriclient.Credential, error) {
			return ioriclient.Credential{Bearer: "synthetic-access", SubjectID: "user:synthetic", ClientID: "synthetic"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	_, meta, err := client.ListVaultItems(t.Context(), "config", routeTestEnvironment, ioriclient.CatalogPage{})
	if err != nil || meta.HTTPStatus != http.StatusOK || calls.Load() != 2 {
		t.Fatalf("client did not retry the temporarily unavailable admission: calls %d, status %d, error %v", calls.Load(), meta.HTTPStatus, err)
	}
}

func TestGatewayValidatesPrivateTLSPolicy(t *testing.T) {
	var upstreamRequests atomic.Int32
	upstreams := proxyUpstreams(t, func(_ Backend, w http.ResponseWriter, _ *http.Request) {
		upstreamRequests.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	good := upstreams[Iori]
	for _, test := range []struct {
		name   string
		origin string
		config *tls.Config
	}{
		{"cleartext", strings.Replace(good.Origin, "https://", "http://", 1), good.TLS},
		{"userinfo", strings.Replace(good.Origin, "https://", "https://user:private@", 1), good.TLS},
		{"path", good.Origin + "/relay", good.TLS},
		{"without trust bundle", good.Origin, &tls.Config{}},
		{"without certificate verification", good.Origin, &tls.Config{RootCAs: good.TLS.RootCAs, InsecureSkipVerify: true}},
		{"incorrect name", good.Origin, &tls.Config{RootCAs: good.TLS.RootCAs, ServerName: "another.example.test"}},
		{"old protocol", good.Origin, &tls.Config{RootCAs: good.TLS.RootCAs, MaxVersion: tls.VersionTLS11}},
	} {
		t.Run(test.name, func(t *testing.T) {
			upstreams[Iori] = Upstream{Origin: test.origin, TLS: test.config}
			_, err := New(routeTestHosts, upstreams, proxyAuthorizerFunc(allowProxyRequest))
			if err == nil || strings.Contains(err.Error(), "private@") {
				t.Fatalf("TLS policy error returned %v", err)
			}
		})
	}

	upstreams[Iori] = Upstream{Origin: good.Origin, TLS: &tls.Config{RootCAs: x509.NewCertPool()}}
	g := testGateway(t, routeTestHosts, upstreams, allowProxyRequest)
	r := gatewayTestRequest(http.MethodGet, routeTestHosts.Primary, "/iori/v1/applications", nil)
	r.Header.Set("Authorization", "Bearer synthetic-access")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable || upstreamRequests.Load() != 0 ||
		!strings.Contains(w.Body.String(), "DEPENDENCY_UNAVAILABLE") || strings.Contains(w.Body.String(), "certificate") {
		t.Fatalf("untrusted upstream did not fail closed: %d, %s", w.Code, w.Body)
	}
}
