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
	allow                 string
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
	return relation == a.allow, a.checkError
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
		{"GET", environments + "/" + routeTestEnvironment + "/specRevisions/1", "", "iori_environment:" + routeTestEnvironment + "#v_readspechistory", false},
		{"POST", environments + "/" + routeTestEnvironment + ":replaceSpec", "{}", "iori_environment:" + routeTestEnvironment + "#v_writespec", false},
		{"POST", secrets, `{"environmentId":"` + routeTestEnvironment + `","name":"example","values":{"t":"value"}}`, "iori_environment:" + routeTestEnvironment + "#v_createsecret", false},
		{"GET", configs + "/" + routeTestConfig + "?includeValues=true", "", "iori_config:" + routeTestConfig + "#v_readconfigvalues", false},
		{"POST", secrets + "/" + routeTestSecret + ":readValue", "{}", "iori_secret:" + routeTestSecret + "#v_readsecretvalue", false},
		{"POST", applications + "/" + routeTestApplication + ":enrollWorkloadIdentity", "{}", "iori_application:" + routeTestApplication + "#v_confirmapplicationregistration", false},
		{"POST", "/iam/v1/memberships", `{"accountId":"acc1"}`, "account:acc1#editor", true},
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
			_, a.allow, _ = strings.Cut(tc.want, "#")
			if err := p.Authorize(t.Context(), route, r); err != nil {
				t.Fatal(err)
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

func TestImageImportRequiresStepUpAndPublication(t *testing.T) {
	path := "/pipeline/v1/applications/" + routeTestApplication + ":importImage"
	r := gatewayTestRequest("POST", routeTestHosts.Primary, path, nil)
	r.Header.Set("Authorization", "Bearer opaque")
	route, _ := Match(routeTestHosts, r)
	a := policyUser()
	p := &Policy{primary: a}
	a.actor.Level = 1
	if err := p.Authorize(t.Context(), route, r); !errors.Is(err, ErrStepUp) || len(a.queries) != 0 {
		t.Fatal("import admitted a weak session")
	}
	a.actor.Level = 2
	if err := p.Authorize(t.Context(), route, r); !errors.Is(err, ErrForbidden) || !slices.Equal(a.queries, []string{"iori_application:" + routeTestApplication + "#v_publishimagerepository"}) {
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
			err := (&Policy{primary: a}).Authorize(t.Context(), route, r)
			if !errors.Is(err, tc.want) || len(a.queries) != tc.count {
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
		if err := (&Policy{catalog: a}).Authorize(t.Context(), route, r); !errors.Is(err, ErrStepUp) || len(a.queries) != 0 {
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
		{"GET", secrets + "?environmentId=" + routeTestApplication, ""},
	} {
		a := policyUser()
		r := httptest.NewRequest(tc.method, "https://"+routeTestHosts.Primary+tc.path, strings.NewReader(tc.body))
		r.Header.Set("Authorization", "Bearer opaque")
		route, _ := Match(routeTestHosts, r)
		if err := (&Policy{primary: a}).Authorize(t.Context(), route, r); !errors.Is(err, ErrInvalidRequest) || len(a.queries) != 0 {
			t.Fatalf("accepted ambiguous scope %s %s: %v, %v", tc.method, tc.path, err, a.queries)
		}
	}
}
