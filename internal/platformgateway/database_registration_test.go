// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/access"
)

const (
	databaseTestOwner     = "usr00000000000000001"
	databaseTestOther     = "usr00000000000000002"
	databaseTestSource    = "db-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	databaseTestPath      = "/iam/v1/childRegistrations/iori/database/" + databaseTestSource
	databaseTestQuery     = "access_binding_id=acb00000000000000008&account_id=acc00000000000000003&application_id=iap-00000000000000001&environment_id=ien-00000000000000002&project_id=prj00000000000000004&service_account_id=sva00000000000000007"
	databaseTestOwnerAuth = "Bearer synthetic.owner.token"
	databaseTestOtherAuth = "Bearer synthetic.other.token"
	databaseTestReceipt   = `{"sourceId":"` + databaseTestSource + `","accountId":"acc00000000000000003","projectId":"prj00000000000000004","applicationId":"iap-00000000000000001","environmentId":"ien-00000000000000002","serviceAccountId":"sva00000000000000007","accessBindingId":"acb00000000000000008","version":"2026-12-20T00:00:00.123456Z"}`
)

func TestGatewayDatabaseRegistrationPreservesCLIContract(t *testing.T) {
	// Exact method, host, body and query sent by the CLI's native receipt lookup.
	target := databaseTestPath + "?" + databaseTestQuery
	var upstreamCalls atomic.Int32
	upstreams := proxyUpstreams(t, func(backend Backend, w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		if backend != Catalog || r.Host != routeTestHosts.Kaname || r.Method != http.MethodGet || r.RequestURI != target || r.ContentLength != 0 {
			t.Error("Kaname did not receive the exact CLI receipt lookup")
		}
		for _, name := range []string{"Origin", "Cookie", "X-Kacho-Principal-Id", "Grpc-Metadata-Authorization", "If-None-Match"} {
			if r.Header.Get(name) != "" {
				t.Errorf("Kaname received %s", name)
			}
		}
		if r.Header.Get("Accept") != "application/json" || r.Header.Get("Cache-Control") != "no-cache, no-store" {
			t.Error("Kaname did not receive a fresh JSON lookup")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=600")
		switch r.Header.Get("Authorization") {
		case databaseTestOwnerAuth:
			_, _ = io.WriteString(w, databaseTestReceipt)
		case databaseTestOtherAuth:
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"code":7,"message":"permission denied"}`)
		default:
			t.Error("Kaname did not receive the caller's Bearer")
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	primary, catalog := policyUser(), policyUser()
	policy := &Policy{primary: primary, catalog: catalog}
	gateway := testGateway(t, routeTestHosts, upstreams, policy.Authorize)
	for _, test := range []struct {
		name, bearer, user, challenge string
		level, status                 int
		upstream, wrongAudience       bool
		revoked                       bool
	}{
		{name: "owner", bearer: databaseTestOwnerAuth, user: "user:" + databaseTestOwner, level: 2, status: 200, upstream: true},
		{name: "other user on the same URL", bearer: databaseTestOtherAuth, user: "user:" + databaseTestOther, level: 2, status: 403, upstream: true},
		{name: "revoked owner on the same URL", bearer: databaseTestOwnerAuth, user: "user:" + databaseTestOwner, level: 2, status: 401, revoked: true},
		{name: "requires fresh step up", bearer: databaseTestOwnerAuth, user: "user:" + databaseTestOwner, level: 1, status: 401, challenge: `acr_values="2"`},
		{name: "rejects service account", bearer: databaseTestOwnerAuth, user: "service_account:" + routeTestSA, level: 2, status: 401},
		{name: "rejects other audience", bearer: databaseTestOwnerAuth, user: "user:" + databaseTestOwner, level: 2, status: 401, wrongAudience: true},
		{name: "rejects anonymous", user: "user:" + databaseTestOwner, level: 2, status: 401},
	} {
		t.Run(test.name, func(t *testing.T) {
			catalog.actor.SubjectID = test.user
			catalog.actor.DirectAudience = "https://" + routeTestHosts.Kaname
			catalog.actor.Level = test.level
			catalog.authError, catalog.token = nil, ""
			if test.wrongAudience {
				catalog.actor.DirectAudience = "https://" + routeTestHosts.Primary
			}
			if test.revoked {
				catalog.authError = access.ErrUnauthenticated
			}
			wantCalls := upstreamCalls.Load()
			if test.upstream {
				wantCalls++
			}
			r := gatewayTestRequest(http.MethodGet, routeTestHosts.Kaname, target, nil)
			r.Header.Set("Accept", "application/json")
			r.Header.Set("Cookie", "session=synthetic")
			r.Header.Set("X-Kacho-Principal-Id", databaseTestOwner)
			r.Header.Set("Grpc-Metadata-Authorization", databaseTestOwnerAuth)
			r.Header.Set("If-None-Match", `"synthetic"`)
			if test.bearer != "" {
				r.Header.Set("Authorization", test.bearer)
			}
			w := httptest.NewRecorder()
			gateway.ServeHTTP(w, r)
			if w.Code != test.status || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status %d, cache control %q, body %q", w.Code, w.Header().Get("Cache-Control"), w.Body)
			}
			if upstreamCalls.Load() != wantCalls || primary.token != "" ||
				catalog.token != strings.TrimPrefix(test.bearer, "Bearer ") || len(catalog.queries) != 0 {
				t.Fatal("receipt lookup did not stay on the caller's catalog channel")
			}
			if !strings.Contains(w.Header().Get("WWW-Authenticate"), test.challenge) {
				t.Fatal("wrong step-up challenge")
			}
			if w.Code == http.StatusOK && w.Body.String() != databaseTestReceipt ||
				w.Code != http.StatusOK && strings.Contains(w.Body.String(), `"version"`) {
				t.Fatalf("wrong receipt exposure for status %d", w.Code)
			}
		})
	}
}

func TestGatewayDatabaseRegistrationRejectsAmbiguousRequests(t *testing.T) {
	target := databaseTestPath + "?" + databaseTestQuery
	upstreams := proxyUpstreams(t, func(_ Backend, _ http.ResponseWriter, _ *http.Request) {
		t.Error("invalid receipt lookup reached an upstream")
	})
	gateway := testGateway(t, routeTestHosts, upstreams, func(_ context.Context, _ Route, _ *http.Request) (Authorization, error) {
		t.Error("invalid receipt lookup reached the authorizer")
		return Authorization{}, ErrForbidden
	})
	_, withoutBinding, _ := strings.Cut(databaseTestQuery, "&")
	for _, test := range []struct {
		name, host, method, path, body string
		status                         int
	}{
		{"wrong host", routeTestHosts.Primary, "GET", target, "", 404},
		{"POST", routeTestHosts.Kaname, "POST", target, "", 404},
		{"HEAD", routeTestHosts.Kaname, "HEAD", target, "", 404},
		{"list", routeTestHosts.Kaname, "GET", "/iam/v1/childRegistrations/iori/database/", "", 404},
		{"child path", routeTestHosts.Kaname, "GET", databaseTestPath + "/child?" + databaseTestQuery, "", 404},
		{"bad source", routeTestHosts.Kaname, "GET", databaseTestPath + "a?" + databaseTestQuery, "", 404},
		{"missing coordinates", routeTestHosts.Kaname, "GET", databaseTestPath + "?" + withoutBinding, "", 400},
		{"duplicate coordinate", routeTestHosts.Kaname, "GET", target + "&account_id=acc00000000000000003", "", 400},
		{"foreign coordinate name", routeTestHosts.Kaname, "GET", strings.Replace(target, "account_id=acc", "accountId=acc", 1), "", 400},
		{"wrong ID type", routeTestHosts.Kaname, "GET", strings.Replace(target, "account_id=acc", "account_id=prj", 1), "", 400},
		{"body", routeTestHosts.Kaname, "GET", target, `{}`, 400},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := gatewayTestRequest(test.method, test.host, test.path, strings.NewReader(test.body))
			r.Header.Set("Authorization", databaseTestOwnerAuth)
			w := httptest.NewRecorder()
			gateway.ServeHTTP(w, r)
			if w.Code != test.status || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status %d, cache control %q", w.Code, w.Header().Get("Cache-Control"))
			}
		})
	}
}
