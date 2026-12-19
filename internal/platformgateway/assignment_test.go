// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/wirejson"
)

func TestGatewayReadsControllerAssignmentWithExactEnvironmentPermission(t *testing.T) {
	const (
		path        = environments + "/" + routeTestEnvironment + "/controllerAssignment"
		foreign     = "ien-00000000000000009"
		foreignPath = environments + "/" + foreign + "/controllerAssignment"
		bearer      = "Bearer synthetic-operator"
	)
	var calls atomic.Int32
	upstreams := proxyUpstreams(t, func(backend Backend, w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if backend != Iori || r.TLS == nil || r.Host != routeTestHosts.Primary || r.Method != http.MethodGet ||
			r.RequestURI != path || r.Header.Get("Authorization") != bearer || r.ContentLength != 0 ||
			r.Header.Get(wirejson.RegistrationAuthorizationHeader) != "" || r.Header.Get(wirejson.VaultAuthorizationHeader) != "" ||
			r.Header.Get(idempotencyHeader) != "" {
			t.Error("Iori upstream did not receive the original scoped read with the operator bearer")
		}
		_, _ = io.WriteString(w, "assignment")
	})
	for _, tc := range []struct {
		name, host, method, path, bearer, allowed string
		status                                    int
		queries                                   []string
	}{
		{"operator", routeTestHosts.Primary, http.MethodGet, path, bearer, "v_readassignment", http.StatusOK,
			[]string{"iori_environment:" + routeTestEnvironment + "#v_readassignment"}},
		{"foreign environment", routeTestHosts.Primary, http.MethodGet, foreignPath, bearer, "v_readassignment", http.StatusNotFound,
			[]string{"iori_environment:" + foreign + "#v_readassignment", "iori_environment:" + foreign + "#v_readenvironment"}},
		{"different permission", routeTestHosts.Primary, http.MethodGet, path, bearer, "v_assigncontroller", http.StatusNotFound,
			[]string{"iori_environment:" + routeTestEnvironment + "#v_readassignment", "iori_environment:" + routeTestEnvironment + "#v_readenvironment"}},
		{"missing bearer", routeTestHosts.Primary, http.MethodGet, path, "", "v_readassignment", http.StatusUnauthorized, nil},
		{"registration host", routeTestHosts.Registration, http.MethodGet, path, bearer, "v_readassignment", http.StatusNotFound, nil},
		{"vault host", routeTestHosts.Vault, http.MethodGet, path, bearer, "v_readassignment", http.StatusNotFound, nil},
		{"assignment GET path with POST", routeTestHosts.Primary, http.MethodPost, path, bearer, "v_readassignment", http.StatusNotFound, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := policyUser()
			a.actor.Level = 1
			a.allow, a.allowObject = tc.allowed, "iori_environment:"+routeTestEnvironment
			g, err := New(routeTestHosts, upstreams, &Policy{primary: a})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(g.CloseIdleConnections)
			r := gatewayTestRequest(tc.method, tc.host, tc.path, nil)
			if tc.bearer != "" {
				r.Header.Set("Authorization", tc.bearer)
			}
			r.Header.Set(wirejson.RegistrationAuthorizationHeader, "Bearer unrelated-registration")
			r.Header.Set(wirejson.VaultAuthorizationHeader, "Bearer unrelated-vault")
			r.Header.Set(idempotencyHeader, "unrelated-write-key")
			w := httptest.NewRecorder()
			before := calls.Load()
			g.ServeHTTP(w, r)
			allowed := tc.status == http.StatusOK
			if w.Code != tc.status || (w.Body.String() == "assignment") != allowed ||
				(calls.Load()-before == 1) != allowed || !slices.Equal(a.queries, tc.queries) {
				t.Fatalf("gateway returned HTTP %d after %d upstream calls and checks %v", w.Code, calls.Load()-before, a.queries)
			}
		})
	}
}
