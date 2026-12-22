// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/PRO-Robotech/iori/internal/cliportal/portalroute"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	workloadusage "github.com/PRO-Robotech/iori/internal/workloadusage/contract"
)

type portalTestTransport func(*http.Request) (*http.Response, error)

func (f portalTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newPortalTestGateway(t *testing.T, authorize Authorizer, handler http.HandlerFunc) *Gateway {
	t.Helper()
	upstream, err := newUpstreamProxy(Upstream{
		Origin: "https://api.internal.test",
		TLS:    &tls.Config{RootCAs: x509.NewCertPool()},
	}, Iori)
	if err != nil {
		t.Fatal(err)
	}
	upstream.ReverseProxy.Transport = portalTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "api.internal.test" || r.Host != routeTestHosts.Primary {
			t.Fatal("diagnostic route did not use the configured Iori origin and original authority")
		}
		recorder := httptest.NewRecorder()
		handler(recorder, r)
		reply := recorder.Result()
		reply.Request = r
		return reply, nil
	})
	return &Gateway{hosts: routeTestHosts, upstreams: map[Backend]*upstreamProxy{Iori: upstream}, authorize: authorize}
}

func TestGatewayConsoleDiagnosticRoutesAndHeaders(t *testing.T) {
	root := "/console/environments/" + routeTestEnvironment
	for _, suffix := range []string{
		"/events", "/resources", "/logs/application", "/logs/build", "/logs/ingress", "/metrics/request-rate",
		"/metrics/http-5xx-rate", "/databases", "/databases/primary/status", "/databases/primary/logs", "/databases/primary/metrics",
	} {
		t.Run(suffix, func(t *testing.T) {
			for _, op := range []struct {
				method, path, name string
			}{
				{http.MethodGet, root + suffix, portalroute.View},
				{http.MethodPost, root + suffix, portalroute.SignIn},
				{http.MethodGet, root + suffix + "/catalog", portalroute.Catalog},
			} {
				wantCursor, wantView := "", ""
				if op.name == portalroute.Catalog {
					wantView = "view-proof"
					if suffix == "/events" {
						wantCursor = "opaque-cursor"
					}
				}
				gateway := newPortalTestGateway(t, proxyAuthorizerFunc(func(context.Context, Route, *http.Request) (Authorization, error) {
					t.Fatal("browser facade attempted bearer authentication at the gateway")
					return Authorization{}, ErrForbidden
				}), func(w http.ResponseWriter, r *http.Request) {
					if r.Method != op.method || r.URL.RequestURI() != op.path || r.Header.Get("Cookie") != "portal=session" ||
						r.Header.Get("Origin") != "https://"+routeTestHosts.Primary ||
						r.Header.Get(portalroute.CursorHeader) != wantCursor || r.Header.Get(portalroute.ViewHeader) != wantView {
						t.Errorf("incorrect browser request or header policy for %s %s", r.Method, r.URL.RequestURI())
					}
					for _, name := range []string{"Authorization", "AccountID", "ProjectID", "X-Forwarded-User", "Forwarded", "Prefer",
						wirejson.RegistrationAuthorizationHeader, wirejson.VaultAuthorizationHeader, metricsgrant.Header} {
						if r.Header.Get(name) != "" {
							t.Errorf("forwarded browser-supplied %s", name)
						}
					}
					w.Header().Set(metricsgrant.Header, "unpublished")
					w.WriteHeader(http.StatusNoContent)
				})
				for _, host := range []string{routeTestHosts.Primary, routeTestHosts.Registration, routeTestHosts.Vault, routeTestHosts.Kaname} {
					req := gatewayTestRequest(op.method, host, op.path, nil)
					req.Header.Set("Cookie", "portal=session")
					req.Header.Set("Origin", "https://"+routeTestHosts.Primary)
					req.Header.Set(portalroute.CursorHeader, "opaque-cursor")
					req.Header.Set(portalroute.ViewHeader, "view-proof")
					for _, name := range []string{"Authorization", "AccountID", "ProjectID", "X-Forwarded-User", "Forwarded", "Prefer",
						wirejson.RegistrationAuthorizationHeader, wirejson.VaultAuthorizationHeader, metricsgrant.Header} {
						req.Header.Set(name, "spoofed")
					}
					wantCode := http.StatusNotFound
					if host == routeTestHosts.Primary {
						wantCode = http.StatusNoContent
					}
					reply := httptest.NewRecorder()
					gateway.ServeHTTP(reply, req)
					if reply.Code != wantCode || reply.Header().Get(metricsgrant.Header) != "" {
						t.Errorf("%s %s on %s returned HTTP %d, wanted %d and no proof", op.method, op.path, host, reply.Code, wantCode)
					}
				}
			}
		})
	}

	gateway := newPortalTestGateway(t, nil, func(http.ResponseWriter, *http.Request) {
		t.Fatal("invalid browser path reached the upstream")
	})
	for _, target := range []string{
		root + "/events/catalog?pageToken=external", root + "/%65vents/catalog", root + "/events/../resources/catalog",
		root + "/logs/pod/catalog", root + "/metrics/custom/catalog", root + "/databases/primary/metrics/read/catalog",
	} {
		reply := httptest.NewRecorder()
		gateway.ServeHTTP(reply, gatewayTestRequest(http.MethodGet, routeTestHosts.Primary, target, nil))
		if reply.Code != http.StatusNotFound && reply.Code != http.StatusBadRequest {
			t.Errorf("%s returned HTTP %d", target, reply.Code)
		}
	}
}

func TestGatewayWorkloadUsageForwardsOnlyExactIOPreference(t *testing.T) {
	path := environments + "/" + routeTestEnvironment + "/resources"
	for _, tc := range []struct {
		name     string
		values   []string
		want     string
		token    string
		wantCode int
	}{
		{"include IO", []string{workloadusage.IOPreference}, workloadusage.IOPreference, "Bearer recipient", http.StatusNoContent},
		{"unknown preference", []string{"return=representation"}, "", "Bearer recipient", http.StatusNoContent},
		{"combined preferences", []string{"include=io, return=representation"}, "", "Bearer recipient", http.StatusNoContent},
		{"repeated preference", []string{workloadusage.IOPreference, workloadusage.IOPreference}, "", "Bearer recipient", http.StatusNoContent},
		{"missing session token", []string{workloadusage.IOPreference}, "", "", http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authority := policyUser()
			authority.allow, authority.allowObject = "v_readrevisionstatus", "iori_environment:"+routeTestEnvironment
			gateway := newPortalTestGateway(t, NewPolicy(authority, nil), func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != path || r.Header.Get("Prefer") != tc.want || r.Header.Get("Authorization") != tc.token ||
					r.Header.Get("Cookie") != "" || r.Header.Get("AccountID") != "" {
					t.Error("usage request changed or forwarded an untrusted header")
				}
				w.WriteHeader(http.StatusNoContent)
			})
			req := gatewayTestRequest(http.MethodGet, routeTestHosts.Primary, path, nil)
			req.Header["Prefer"] = tc.values
			req.Header.Set("AccountID", "spoofed")
			req.Header.Set("Cookie", "portal=session")
			if tc.token != "" {
				req.Header.Set("Authorization", tc.token)
			}
			reply := httptest.NewRecorder()
			gateway.ServeHTTP(reply, req)
			var wantChecks []string
			if tc.token != "" {
				wantChecks = []string{authority.allowObject + "#" + authority.allow}
			}
			if reply.Code != tc.wantCode || !slices.Equal(authority.queries, wantChecks) {
				t.Fatalf("HTTP %d, permission checks %v", reply.Code, authority.queries)
			}
		})
	}
}
