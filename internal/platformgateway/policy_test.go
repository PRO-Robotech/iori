// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"go.yaml.in/yaml/v3"
)

type policyAuthority struct {
	actor                 access.Actor
	authError, checkError error
	token                 string
	queries               []string
	allow, allowObject    string
}

func policyUser() *policyAuthority {
	return &policyAuthority{actor: access.Actor{SubjectID: "user:actor", ClientID: "cli", Level: 2, ExpiresAt: time.Now().Add(time.Minute)}}
}

func (a *policyAuthority) Authenticate(_ context.Context, bearer string) (access.Actor, error) {
	a.token = bearer
	return a.actor, a.authError
}
func (a *policyAuthority) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	if a.actor != actor || access.TraceIDFromContext(ctx) == "" {
		return false, errors.New("unbound permission check")
	}
	a.queries = append(a.queries, object+"#"+relation)
	return relation == a.allow && (a.allowObject == "" || object == a.allowObject), a.checkError
}

func TestProtectedMethodPolicyCoverage(t *testing.T) {
	for _, profile := range []struct {
		group  routeGroup
		policy map[string]permission
	}{{ioriAPI, primaryPermissions}, {kanameCatalog, catalogPermissions}} {
		if len(profile.group.rules) != len(profile.policy) {
			t.Fatalf("policy size differs on %s", profile.group.backend)
		}
		for _, operation := range profile.group.rules {
			rule, ok := profile.policy[operation.name]
			if !ok || rule.source == 0 || rule.level < 1 || rule.level > 2 || rule.source != serviceDecision && (rule.kind == "" || rule.relation == "") {
				t.Errorf("invalid protected route %q", operation.name)
			}
		}
	}
	raw, err := os.ReadFile("../../docs/product/production/openapi-v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]struct {
			Name   string `yaml:"operationId"`
			Action string `yaml:"x-kaname-action"`
		} `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	for _, path := range spec.Paths {
		for _, op := range path {
			rule := primaryPermissions[op.Name]
			if rule.source == serviceDecision {
				continue
			}
			want := "v_" + strings.ToLower(op.Action)
			if rule.kind == "project" {
				want = op.Action
			}
			if rule.relation != want {
				t.Errorf("%s uses %s, contract %s", op.Name, rule.relation, want)
			}
		}
	}
}

func TestPolicyResolvesExactAudienceAndResource(t *testing.T) {
	for _, tc := range []struct {
		method, path, body, want string
		catalog                  bool
	}{
		{"POST", "/pipeline/v1/applications/" + routeTestApplication + ":importImage", "{}", "iori_application:" + routeTestApplication + "#v_publishimagerepository", false},
		{"GET", applications + "?projectId=prj1", "", "project:prj1#viewer", false},
		{"POST", applications, `{"projectId":"prj1","name":"test"}`, "project:prj1#editor", false},
		{"GET", environments + "?applicationId=" + routeTestApplication, "", "iori_application:" + routeTestApplication + "#v_listenvironments", false},
		{"POST", environments, `{"applicationId":"` + routeTestApplication + `"}`, "iori_application:" + routeTestApplication + "#v_reserveenvironment", false},
		{"DELETE", environments + "/" + routeTestEnvironment + "?applicationId=" + routeTestApplication + "&expectedRevision=0", "", "iori_application:" + routeTestApplication + "#v_reserveenvironment", false},
		{"POST", environments + "/" + routeTestEnvironment + ":prepareDeletion", `{"applicationId":"` + routeTestApplication + `","expectedRevision":"2"}`, "iori_application:" + routeTestApplication + "#v_reserveenvironment", false},
		{"POST", environments + "/" + routeTestEnvironment + ":completeDeletion", `{"applicationId":"` + routeTestApplication + `","expectedRevision":"2","withdrawalReceipt":"fixture"}`, "iori_application:" + routeTestApplication + "#v_reserveenvironment", false},
		{"GET", environments + "/" + routeTestEnvironment + "/specRevisions/1", "", "iori_environment:" + routeTestEnvironment + "#v_readspechistory", false},
		{"GET", environments + "/" + routeTestEnvironment + "/databaseRequests/primary/status", "", "iori_environment:" + routeTestEnvironment + "#v_readenvironment", false},
		{"GET", environments + "/" + routeTestEnvironment + "/databaseRequests/primary/metrics", "", "iori_environment:" + routeTestEnvironment + "#v_readrevisionstatus", false},
		{"POST", environments + "/" + routeTestEnvironment + ":replaceSpec", "{}", "iori_environment:" + routeTestEnvironment + "#v_writespec", false},
		{"POST", secrets, `{"environmentId":"` + routeTestEnvironment + `","name":"example","values":{"t":"value"}}`, "iori_environment:" + routeTestEnvironment + "#v_createsecret", false},
		{"GET", configs + "/" + routeTestConfig + "?includeValues=true", "", "iori_config:" + routeTestConfig + "#v_readconfigvalues", false},
		{"POST", secrets + "/" + routeTestSecret + ":readValue", "{}", "iori_secret:" + routeTestSecret + "#v_readsecretvalue", false},
		{"POST", applications + "/" + routeTestApplication + ":enrollWorkloadIdentity", "{}", "iori_application:" + routeTestApplication + "#v_confirmapplicationregistration", false},
		{"POST", "/iam/v1/memberships", `{"accountId":"acc00000000000000001","email":"team@example.test"}`, "account:acc00000000000000001#editor", true},
		{"POST", serviceAccounts, `{"accountId":"acc1"}`, "account:acc1#service_account_creator", true},
		{"GET", serviceAccounts + "/" + routeTestSA + "/keys", "", "iam_service_account:" + routeTestSA + "#v_list", true},
		{"POST", serviceAccounts + "/" + routeTestSA + "/keys", "{}", "iam_service_account:" + routeTestSA + "#v_update", true},
		{"GET", accessBindings + "/" + routeTestBinding, "", "iam_access_binding:" + routeTestBinding + "#v_get", true},
		{"POST", "/iam/v1/childRegistrations:register", `{"projectId":"prj1","resourceId":"a","resourceType":"iori.application","parentId":"prj1"}`, "project:prj1#admin", true},
	} {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			host := routeTestHosts.Primary
			a, other := policyUser(), policyUser()
			p := &Policy{primary: a, catalog: other}
			if tc.catalog {
				host = routeTestHosts.Kaname
				p.primary, p.catalog = other, a
			}
			r := httptest.NewRequest(tc.method, "https://"+host+tc.path, strings.NewReader(tc.body))
			r.Header.Set("Authorization", "Bearer opaque")
			route, ok := Match(routeTestHosts, r)
			if !ok {
				t.Fatal("no route")
			}
			resource, action, _ := strings.Cut(tc.want, "#")
			a.allow = action
			admission, err := p.Authorize(t.Context(), route, r)
			if err != nil {
				t.Fatal(err)
			}
			confirmed, ok := admission.confirmed()
			if !ok || confirmed.target.backend != route.Backend || confirmed.target.route != route.Name ||
				confirmed.target.host != r.Host || confirmed.target.method != r.Method || confirmed.target.path != r.URL.Path ||
				confirmed.grant.subjectID != a.actor.SubjectID || confirmed.grant.clientID != a.actor.ClientID ||
				confirmed.grant.accountID != a.actor.AccountID || confirmed.grant.level != a.actor.Level ||
				confirmed.grant.resource != resource || confirmed.grant.action != action ||
				!confirmed.grant.expiresAt.Equal(a.actor.ExpiresAt) {
				t.Fatal("exact decision lost its subject, action, resource, or route")
			}
			if other.token != "" || a.token != "opaque" || !slices.Equal(a.queries, []string{tc.want}) {
				t.Fatalf("wrong admission %v", a.queries)
			}
			got, err := io.ReadAll(r.Body)
			if err != nil || string(got) != tc.body {
				t.Fatal("changed body")
			}
		})
	}
}

func TestPolicyGrantsNoExactPermissionForVisibilityOrDeferredDecision(t *testing.T) {
	for _, tc := range []struct {
		name, host, path, allow string
		outcome                 authorizationOutcome
		checks                  int
	}{
		{"visible environment", routeTestHosts.Primary, environments + "/" + routeTestEnvironment + "/specRevisions/1", "v_readenvironment", visibilityOnly, 2},
		{"visible config", routeTestHosts.Primary, configs + "/" + routeTestConfig + "?includeValues=true", "v_readconfig", visibilityOnly, 2},
		{"Iori decision", routeTestHosts.Primary, applications + "/" + routeTestApplication, "", decisionDeferred, 0},
		{"Kaname decision", routeTestHosts.Kaname, "/iam/v1/me", "", decisionDeferred, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := policyUser()
			a.allow = tc.allow
			r := gatewayTestRequest(http.MethodGet, tc.host, tc.path, nil)
			r.Header.Set("Authorization", "Bearer opaque")
			route, ok := Match(routeTestHosts, r)
			if !ok {
				t.Fatal("no route")
			}
			ctx := access.WithTraceID(t.Context(), "local-request-id")
			admission, err := (&Policy{primary: a, catalog: a}).Authorize(ctx, route, r)
			if err != nil || len(a.queries) != tc.checks || admission.outcome != tc.outcome ||
				!admission.admits(authorizationTargetFor(ctx, route, r)) {
				t.Fatalf("admission = %v, checks = %v, err = %v", admission.outcome, a.queries, err)
			}
			if confirmed, ok := admission.confirmed(); ok || confirmed != (confirmedAuthorization{}) {
				t.Fatal("admission without an exact allow produced a grant")
			}
		})
	}
}

func TestVisibleEnvironmentDefersRegistrationToIori(t *testing.T) {
	path := environments + "/" + routeTestEnvironment + "/specRevisions/1"
	for _, status := range []int{http.StatusNotFound, http.StatusForbidden} {
		a := policyUser()
		a.allow = "v_readenvironment"
		upstreams := proxyUpstreams(t, func(backend Backend, w http.ResponseWriter, r *http.Request) {
			if backend != Iori || r.Method != "GET" || r.URL.Path != path || r.Header.Get("Authorization") != "Bearer opaque" {
				t.Error("service decision lost the original user or object")
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, "canonical")
		})
		g, err := New(routeTestHosts, upstreams, &Policy{primary: a})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(g.CloseIdleConnections)
		r := gatewayTestRequest("GET", routeTestHosts.Primary, path, nil)
		r.Header.Set("Authorization", "Bearer opaque")
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		object := "iori_environment:" + routeTestEnvironment
		if w.Code != status || w.Body.String() != "canonical" || !slices.Equal(a.queries, []string{object + "#v_readspechistory", object + "#v_readenvironment"}) {
			t.Fatalf("visible environment: %d, %v", w.Code, a.queries)
		}
		a.allow = ""
		w = httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != http.StatusNotFound || w.Body.String() == "canonical" {
			t.Fatal("invisible environment reached the upstream")
		}
	}
}

func TestGatewayProjectCreationRequiresEditorOnBodyAccount(t *testing.T) {
	const (
		path    = "/iam/v1/projects"
		account = "acc00000000000000001"
		foreign = "acc00000000000000002"
		bearer  = "Bearer synthetic-catalog-token"
		body    = `{"accountId":"` + account + `","name":"test-project","description":"Demo","labels":{"team":"platform"}}`
		result  = `{"id":"iop00000000000000006","done":true}`
	)
	var calls atomic.Int32
	upstreams := proxyUpstreams(t, func(backend Backend, w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		raw, err := io.ReadAll(r.Body)
		if err != nil || string(raw) != body || backend != Catalog || r.Method != http.MethodPost ||
			r.RequestURI != path || r.Host != routeTestHosts.Kaname ||
			r.Header.Get("Authorization") != bearer || r.Header.Get("Content-Type") != "application/json" {
			t.Error("Kaname did not receive the original authorized project request")
		}
		if r.Header.Get("X-Kacho-Principal-Id") != "" || r.Header.Get("Cookie") != "" {
			t.Error("Kaname received caller-supplied identity headers")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, result)
	})
	for _, tc := range []struct {
		name, body, accountID string
		edit                  func(*policyAuthority, *http.Request)
		status                int
	}{
		{"editor at first factor", body, account, nil, http.StatusOK},
		{"editor at second factor", body, account, func(a *policyAuthority, _ *http.Request) { a.actor.Level = 2 }, http.StatusOK},
		{"viewer", body, account, func(a *policyAuthority, _ *http.Request) { a.allow = "viewer" }, http.StatusForbidden},
		{"foreign account", `{"accountId":"` + foreign + `","name":"test-project"}`, foreign, nil, http.StatusForbidden},
		{"no bearer", body, "", func(_ *policyAuthority, r *http.Request) { r.Header.Del("Authorization") }, http.StatusUnauthorized},
		{"wrong audience", body, "", func(a *policyAuthority, _ *http.Request) { a.authError = access.ErrUnauthenticated }, http.StatusUnauthorized},
		{"service account", body, "", func(a *policyAuthority, _ *http.Request) { a.actor.SubjectID = "service_account:sva1" }, http.StatusUnauthorized},
		{"controller", body, "", func(a *policyAuthority, _ *http.Request) { a.actor.InstallationController = true }, http.StatusUnauthorized},
		{"no interactive factor", body, "", func(a *policyAuthority, _ *http.Request) { a.actor.Level = 0 }, http.StatusUnauthorized},
		{"permission unavailable", body, account, func(a *policyAuthority, _ *http.Request) { a.checkError = access.ErrUnavailable }, http.StatusServiceUnavailable},
		{"missing account", `{"name":"test-project"}`, "", nil, http.StatusBadRequest},
		{"mismatched request type", `{"accountId":"` + account + `","userId":"usr1"}`, "", nil, http.StatusBadRequest},
		{"ambiguous parent", `{"accountId":"` + account + `","account_id":"` + foreign + `"}`, "", nil, http.StatusBadRequest},
		{"query parent", body, "", func(_ *policyAuthority, r *http.Request) { r.URL.RawQuery = "accountId=" + foreign }, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, primary := policyUser(), policyUser()
			a.actor.Level, a.allow, a.allowObject = 1, "editor", "account:"+account
			g, err := New(routeTestHosts, upstreams, &Policy{primary: primary, catalog: a})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(g.CloseIdleConnections)
			r := gatewayTestRequest(http.MethodPost, routeTestHosts.Kaname, path, strings.NewReader(tc.body))
			r.Header.Set("Authorization", bearer)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Cookie", "kaname_session=untrusted")
			r.Header.Set("X-Kacho-Principal-Id", "usr-untrusted")
			if tc.edit != nil {
				tc.edit(a, r)
			}
			prior := calls.Load()
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("project create response = %d, want %d", w.Code, tc.status)
			}
			if tc.status == http.StatusOK {
				if calls.Load() != prior+1 || w.Body.String() != result {
					t.Fatal("gateway did not relay the original Kaname operation")
				}
			} else if calls.Load() != prior {
				t.Fatal("a rejected project request reached an upstream")
			}
			if a.token != strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") || primary.token != "" {
				t.Fatal("gateway did not authenticate the original bearer using the catalog authority")
			}
			var wantQueries []string
			if tc.accountID != "" {
				wantQueries = []string{"account:" + tc.accountID + "#editor"}
			}
			if !slices.Equal(a.queries, wantQueries) {
				t.Fatalf("permission checks = %v, want %v", a.queries, wantQueries)
			}
			if a.actor.Level == 0 && w.Header().Get("WWW-Authenticate") != `Bearer error="insufficient_user_authentication", acr_values="1"` {
				t.Fatal("gateway challenged for the wrong project creation authentication level")
			}
		})
	}
}

func TestImageImportRequiresStepUpAndPublication(t *testing.T) {
	path := "/pipeline/v1/applications/" + routeTestApplication + ":importImage"
	r := gatewayTestRequest("POST", routeTestHosts.Primary, path, nil)
	r.Header.Set("Authorization", "Bearer opaque")
	route, _ := Match(routeTestHosts, r)
	a := policyUser()
	p := &Policy{primary: a}
	a.actor.Level = 1
	if admission, err := p.Authorize(t.Context(), route, r); admission != (Authorization{}) || !errors.Is(err, ErrStepUp) || len(a.queries) != 0 {
		t.Fatal("import admitted a weak session")
	}
	a.actor.Level = 2
	if admission, err := p.Authorize(t.Context(), route, r); admission != (Authorization{}) || !errors.Is(err, ErrForbidden) || !slices.Equal(a.queries, []string{"iori_application:" + routeTestApplication + "#v_publishimagerepository"}) {
		t.Fatal("import without permission must be forbidden")
	}
}

func TestGatewayDeniesBeforeProxyAndPreservesVisibility(t *testing.T) {
	cases := []struct {
		name  string
		edit  func(*policyAuthority, *http.Request)
		want  error
		count int
	}{
		{"hidden", func(*policyAuthority, *http.Request) {}, ErrNotFound, 2},
		{"visible", func(a *policyAuthority, _ *http.Request) { a.allow = "viewer" }, ErrForbidden, 2},
		{"revoked during check", func(a *policyAuthority, _ *http.Request) { a.checkError = access.ErrUnauthenticated }, ErrUnauthorized, 1},
		{"unavailable", func(a *policyAuthority, _ *http.Request) { a.checkError = access.ErrUnavailable }, ErrUnavailable, 1},
		{"auth outage", func(a *policyAuthority, _ *http.Request) { a.authError = errors.New("opaque") }, ErrUnavailable, 0},
		{"wrong token", func(a *policyAuthority, _ *http.Request) { a.authError = access.ErrUnauthenticated }, ErrUnauthorized, 0},
		{"machine", func(a *policyAuthority, _ *http.Request) { a.actor.SubjectID = "service_account:sva1" }, ErrUnauthorized, 0},
		{"controller", func(a *policyAuthority, _ *http.Request) { a.actor.InstallationController = true }, ErrUnauthorized, 0},
		{"expired", func(a *policyAuthority, _ *http.Request) { a.actor.ExpiresAt = time.Now() }, ErrUnauthorized, 0},
		{"duplicate", func(_ *policyAuthority, r *http.Request) { r.Header.Add("Authorization", "Bearer another") }, ErrUnauthorized, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := policyUser()
			r := httptest.NewRequest("POST", "https://"+routeTestHosts.Primary+applications, strings.NewReader(`{"projectId":"project"}`))
			r.Header.Set("Authorization", "Bearer opaque")
			tc.edit(a, r)
			route, _ := Match(routeTestHosts, r)
			admission, err := (&Policy{primary: a}).Authorize(t.Context(), route, r)
			if admission != (Authorization{}) || !errors.Is(err, tc.want) || len(a.queries) != tc.count {
				t.Fatalf("got %v, calls %v", err, a.queries)
			}
		})
	}
	for _, path := range []string{"/iam/v1/memberships", serviceAccounts + "/" + routeTestSA + "/keys", accessBindings, accessBindings + "/" + routeTestBinding + ":revoke"} {
		a := policyUser()
		a.actor.Level = 1
		r := httptest.NewRequest("POST", "https://"+routeTestHosts.Kaname+path, nil)
		r.Header.Set("Authorization", "Bearer opaque")
		route, _ := Match(routeTestHosts, r)
		if admission, err := (&Policy{catalog: a}).Authorize(t.Context(), route, r); admission != (Authorization{}) || !errors.Is(err, ErrStepUp) || len(a.queries) != 0 {
			t.Errorf("no step-up on %s: %v", path, err)
		}
	}
}

func TestGatewayRefusesAmbiguousScopeBeforeIAMCheck(t *testing.T) {
	for _, tc := range []struct{ method, path, body string }{
		{"POST", applications, `{"projectId":"p1","projectId":"p2"}`},
		{"POST", applications, `{"projectId":"p1","project_id":"p2"}`},
		{"POST", applications, `{"projectId":"p1"}{}`},
		{"POST", applications, `{"projectId":"project:another"}`},
		{"POST", applications, strings.Repeat("x", 256<<10+1)},
		{"POST", applications + "?projectId=p2", `{"projectId":"p1"}`},
		{"GET", applications + "?projectId=p&%70rojectId=q", ""},
		{"GET", environments + "?applicationId=" + routeTestEnvironment, ""},
		{"DELETE", environments + "/" + routeTestEnvironment + "?applicationId=" + routeTestApplication + "&applicationId=" + routeTestApplication + "&expectedRevision=0", ""},
		{"GET", secrets + "?environmentId=" + routeTestApplication, ""},
	} {
		a := policyUser()
		r := httptest.NewRequest(tc.method, "https://"+routeTestHosts.Primary+tc.path, strings.NewReader(tc.body))
		r.Header.Set("Authorization", "Bearer opaque")
		route, _ := Match(routeTestHosts, r)
		if admission, err := (&Policy{primary: a}).Authorize(t.Context(), route, r); admission != (Authorization{}) || !errors.Is(err, ErrInvalidRequest) || len(a.queries) != 0 {
			t.Fatalf("accepted ambiguous scope %s %s: %v, %v", tc.method, tc.path, err, a.queries)
		}
	}
}
