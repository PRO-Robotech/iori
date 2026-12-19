// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	projectGrantsTestID     = "prj00000000000000001"
	projectGrantsTestPath   = "/iam/v1/projects/" + projectGrantsTestID + "/ioriGrants"
	projectGrantsTestOrigin = "https://kaname.example.test:9096"
	projectGrantsTestUser   = "usr00000000000000001"
	projectGrantsTestBearer = "Bearer synthetic-native-user"
)

func projectGrantsTestRequest() *http.Request {
	r := gatewayTestRequest(http.MethodGet, routeTestHosts.Kaname, projectGrantsTestPath, nil)
	r.Header.Set("Authorization", projectGrantsTestBearer)
	r.Header.Set("Origin", projectGrantsTestOrigin)
	return r
}

func projectGrantsTestBinding() *iamv1.AccessBinding {
	return &iamv1.AccessBinding{
		Id: routeTestBinding, ScopeType: projectGrantsScope, ScopeId: projectGrantsTestID,
		RoleId: ioriclient.ProjectGrantOperatorRole, Status: iamv1.AccessBinding_ACTIVE,
		SubjectType: "user", SubjectId: projectGrantsTestUser, GrantedByUserId: projectGrantsTestUser,
		Subjects: []*iamv1.Subject{{Type: iamv1.SubjectType_SUBJECT_TYPE_USER, Id: projectGrantsTestUser}},
		Target: &iamv1.AccessTarget{Target: &iamv1.AccessTarget_Resources{Resources: &iamv1.AccessTargetResources{
			Resources: []*iamv1.ResourceRef{{Type: "iori.environment", Id: routeTestEnvironment}},
		}}},
		Labels:       map[string]string{"email": "private@example.invalid"},
		AccessLabels: map[string]string{"access": "private"},
	}
}

func projectGrantsTestPage(t *testing.T, token string, bindings ...*iamv1.AccessBinding) string {
	t.Helper()
	raw, err := (protojson.MarshalOptions{EmitUnpopulated: true}).Marshal(&iamv1.ListAccessBindingsResponse{
		AccessBindings: bindings, NextPageToken: token,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func projectGrantsTestToken(n int, id string) string {
	return pagetoken.Encode(pagetoken.Cursor{ID: id, CreatedAt: time.Unix(1700000000, int64(n))})
}

func TestGatewayProjectsOnlyIoriGrantsAcrossKanamePages(t *testing.T) {
	unrelated := projectGrantsTestBinding()
	unrelated.Id, unrelated.RoleId = "acb00000000000000010", "rol00000000000000001"
	token := projectGrantsTestToken(1, unrelated.Id)
	emptyToken := projectGrantsTestToken(2, "acb00000000000000011")
	invalidTarget := projectGrantsTestBinding()
	invalidTarget.Id = "acb00000000000000012"
	invalidTarget.GetTarget().GetResources().Resources[0].Type = "registry.repository"
	pages := []string{
		projectGrantsTestPage(t, token, unrelated),
		projectGrantsTestPage(t, emptyToken),
		projectGrantsTestPage(t, "", invalidTarget, projectGrantsTestBinding()),
	}
	tokens := []string{"", token, emptyToken}
	var calls atomic.Int32
	upstreams := proxyUpstreams(t, func(backend Backend, w http.ResponseWriter, r *http.Request) {
		i := int(calls.Add(1) - 1)
		if i >= len(pages) {
			t.Error("extra upstream exchange")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		want := url.Values{
			"resourceType": {"project"}, "resourceId": {projectGrantsTestID},
			"scopeType": {"iam.project"}, "scopeId": {projectGrantsTestID}, "pageSize": {"25"},
		}
		if tokens[i] != "" {
			want.Set("pageToken", tokens[i])
		}
		if backend != Catalog || r.Method != http.MethodGet || r.URL.Path != "/iam/v1/accessBindings:listByScope" ||
			!reflect.DeepEqual(r.URL.Query(), want) || r.ContentLength != 0 || r.Header.Get("Accept") != "application/json" ||
			r.Header.Get("Authorization") != projectGrantsTestBearer || r.Header.Get("Origin") != projectGrantsTestOrigin ||
			r.Header.Get("Cookie") != "" || r.Header.Get("X-Kacho-Principal-Id") != "" {
			t.Error("incorrect native project binding list request")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "private")
		w.Header().Set("Location", "/private")
		w.Header().Set("X-Private", "private")
		_, _ = io.WriteString(w, pages[i])
	})
	catalog := policyUser()
	catalog.actor.Level = 1
	g := testGateway(t, routeTestHosts, upstreams, (&Policy{catalog: catalog}).Authorize)
	r := projectGrantsTestRequest()
	r.Body = io.NopCloser(strings.NewReader(""))
	r.Header.Set("Cookie", "security-context=untrusted")
	r.Header.Set("X-Kacho-Principal-Id", "untrusted")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	var list ioriclient.KanameProjectGrantList
	want := ioriclient.KanameProjectGrantDetails{
		BindingID: routeTestBinding, ProjectID: projectGrantsTestID, RoleID: ioriclient.ProjectGrantOperatorRole,
		SubjectType: "user", SubjectID: projectGrantsTestUser, TargetType: "resources", Status: "ACTIVE",
		Targets: []ioriclient.KanameProjectGrantTarget{{Type: "iori.environment", ID: routeTestEnvironment}},
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &list) != nil ||
		!reflect.DeepEqual(list.Grants, []ioriclient.KanameProjectGrantDetails{want}) {
		t.Fatalf("unexpected projected list: %d %s", w.Code, w.Body)
	}
	if calls.Load() != int32(len(pages)) || catalog.token != "synthetic-native-user" || len(catalog.queries) != 0 {
		t.Fatalf("wrong catalog admission or pagination: %d pages, %d extra permission checks", calls.Load(), len(catalog.queries))
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Location") != "" ||
		w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-Private") != "" {
		t.Error("unexpected response headers")
	}
	for _, private := range []string{token, emptyToken, unrelated.Id, unrelated.RoleId, invalidTarget.Id, "private", "accessLabels", "nextPageToken"} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatalf("projection exposed upstream data: %s", w.Body)
		}
	}
}

func TestGatewayRejectsBroadOrUnverifiedProjectGrantRequests(t *testing.T) {
	upstreams := proxyUpstreams(t, func(Backend, http.ResponseWriter, *http.Request) {
		t.Error("unverified request reached an upstream")
	})
	g := testGateway(t, routeTestHosts, upstreams, func(context.Context, Route, *http.Request) error {
		t.Error("invalid request reached the authorizer")
		return ErrForbidden
	})
	for _, tc := range []struct {
		name, method, path, host, query, body, bearer string
		origins                                       []string
		status                                        int
	}{
		{name: "raw list", path: bindingsByScopePath, status: http.StatusNotFound},
		{name: "generic list", path: accessBindings, status: http.StatusNotFound},
		{name: "foreign host", host: routeTestHosts.Primary, status: http.StatusNotFound},
		{name: "write", method: http.MethodPost, status: http.StatusNotFound},
		{name: "account", path: strings.Replace(projectGrantsTestPath, "prj", "acc", 1), status: http.StatusNotFound},
		{name: "noncanonical", path: strings.Replace(projectGrantsTestPath, "prj", "%70rj", 1), status: http.StatusBadRequest},
		{name: "caller types", query: "resource_type=account&scopeType=iam.account", status: http.StatusBadRequest},
		{name: "caller IDs", query: "projectId=" + projectGrantsTestID + "&scopeId=prj00000000000000002", status: http.StatusBadRequest},
		{name: "caller size or token", query: "pageSize=1000&pageToken=untrusted", status: http.StatusBadRequest},
		{name: "caller filters", query: "filter=role%3Dunrelated", status: http.StatusBadRequest},
		{name: "body", body: `{}`, status: http.StatusBadRequest},
		{name: "foreign origin", origins: []string{"https://other.example.test"}, status: http.StatusBadRequest},
		{name: "ambiguous origin", origins: []string{projectGrantsTestOrigin, projectGrantsTestOrigin}, status: http.StatusBadRequest},
		{name: "missing origin", origins: []string{}, status: http.StatusBadRequest},
		{name: "non-bearer", bearer: "Basic data", status: http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := projectGrantsTestRequest()
			if tc.method != "" {
				r.Method = tc.method
			}
			if tc.path != "" {
				r.URL, _ = url.Parse(tc.path)
			}
			if tc.host != "" {
				r.Host = tc.host
			}
			if tc.origins != nil {
				r.Header["Origin"] = tc.origins
			}
			if tc.bearer != "" {
				r.Header.Set("Authorization", tc.bearer)
			}
			r.URL.RawQuery = tc.query
			if tc.body != "" {
				r.Body, r.ContentLength = io.NopCloser(strings.NewReader(tc.body)), int64(len(tc.body))
			}
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d", w.Code, tc.status)
			}
		})
	}
}

func TestGatewayDiscardsGrantPagesOnLaterKanameDenial(t *testing.T) {
	first := projectGrantsTestPage(t, projectGrantsTestToken(1, routeTestBinding), projectGrantsTestBinding())
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusTemporaryRedirect} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			var calls atomic.Int32
			upstreams := proxyUpstreams(t, func(_ Backend, w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if calls.Add(1) == 1 {
					_, _ = io.WriteString(w, first)
					return
				}
				w.Header().Set("Location", "/private")
				w.WriteHeader(code)
				_, _ = io.WriteString(w, `{"message":"private"}`)
			})
			g := testGateway(t, routeTestHosts, upstreams, allowProxyRequest)
			w := httptest.NewRecorder()
			g.ServeHTTP(w, projectGrantsTestRequest())
			want := code
			if code == http.StatusTemporaryRedirect {
				want = http.StatusServiceUnavailable
			}
			if w.Code != want || calls.Load() != 2 || strings.Contains(w.Body.String(), routeTestBinding) ||
				strings.Contains(w.Body.String(), "private") || w.Header().Get("Location") != "" {
				t.Fatalf("failed page reached caller: %d, %d calls, %s", w.Code, calls.Load(), w.Body)
			}
		})
	}
}

func TestGatewayRequiresCatalogAuthorizationBeforeProjectGrantRead(t *testing.T) {
	upstreams := proxyUpstreams(t, func(Backend, http.ResponseWriter, *http.Request) {
		t.Error("denied caller reached Kaname")
	})
	catalog := policyUser()
	catalog.actor.SubjectID = "service_account:machine"
	g := testGateway(t, routeTestHosts, upstreams, (&Policy{catalog: catalog}).Authorize)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, projectGrantsTestRequest())
	if w.Code != http.StatusUnauthorized || catalog.token != "synthetic-native-user" {
		t.Fatalf("project grant authorization returned %d", w.Code)
	}
	catalog.actor = policyUser().actor
	catalog.actor.Level = 0
	w = httptest.NewRecorder()
	g.ServeHTTP(w, projectGrantsTestRequest())
	if !strings.Contains(w.Header().Get("WWW-Authenticate"), `acr_values="1"`) {
		t.Fatalf("unexpected project grant step-up response: %d %v", w.Code, w.Header())
	}
}

type projectGrantsRoundTripFunc func(*http.Request) (*http.Response, error)

func (f projectGrantsRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func projectGrantsTestResponse(page string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK, ContentLength: -1, Body: io.NopCloser(strings.NewReader(page)),
		Header: http.Header{"Content-Type": {"application/json"}},
	}
}

func TestListProjectGrantsRejectsInvalidKanamePages(t *testing.T) {
	endpoint := &url.URL{Scheme: "https", Host: "kaname.example.test:9098"}
	good := projectGrantsTestBinding()
	token := projectGrantsTestToken(1, routeTestBinding)
	otherProject := projectGrantsTestBinding()
	otherProject.ScopeId = "prj00000000000000002"
	overfull := make([]*iamv1.AccessBinding, 26)
	for i := range overfull {
		overfull[i] = good
	}
	for _, tc := range []struct {
		name  string
		pages []string
	}{
		{"invalid cursor", []string{projectGrantsTestPage(t, "unparseable-cursor", good)}},
		{"wrong cursor ID", []string{projectGrantsTestPage(t, projectGrantsTestToken(1, projectGrantsTestID), good)}},
		{"repeated cursor", []string{projectGrantsTestPage(t, token, good), projectGrantsTestPage(t, token)}},
		{"regressing cursor", []string{projectGrantsTestPage(t, token, good), projectGrantsTestPage(t, projectGrantsTestToken(0, routeTestBinding))}},
		{"repeated binding", []string{projectGrantsTestPage(t, token, good), projectGrantsTestPage(t, "", good)}},
		{"foreign scope", []string{projectGrantsTestPage(t, "", otherProject)}},
		{"too many bindings", []string{projectGrantsTestPage(t, "", overfull...)}},
		{"invalid body", []string{`{"nextPageToken":"a","nextPageToken":"b"}`}},
		{"oversized page", []string{projectGrantsTestPage(t, token, good) + strings.Repeat(" ", projectGrantsPageBytes)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			transport := projectGrantsRoundTripFunc(func(*http.Request) (*http.Response, error) {
				if calls == len(tc.pages) {
					t.Fatal("extra upstream exchange")
				}
				response := projectGrantsTestResponse(tc.pages[calls])
				calls++
				return response, nil
			})
			got, err := listProjectGrants(t.Context(), transport, endpoint, projectGrantsTestRequest(), projectGrantsTestID)
			if !errors.Is(err, ErrUnavailable) || got != nil || calls != len(tc.pages) {
				t.Fatalf("invalid upstream response was accepted: %v, %v, %d calls", got, err, calls)
			}
		})
	}
}

func TestListProjectGrantsEnforcesScanBudgets(t *testing.T) {
	endpoint := &url.URL{Scheme: "https", Host: "kaname.example.test:9098"}
	for _, tc := range []struct {
		name, padding string
		wantCalls     int
	}{
		{"page count", "", projectGrantsMaxPages},
		{"total bytes", strings.Repeat(" ", projectGrantsPageBytes-256), projectGrantsTotalBytes/projectGrantsPageBytes + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			transport := projectGrantsRoundTripFunc(func(*http.Request) (*http.Response, error) {
				calls++
				cursor := projectGrantsTestToken(calls, routeTestBinding)
				return projectGrantsTestResponse(projectGrantsTestPage(t, cursor) + tc.padding), nil
			})
			got, err := listProjectGrants(t.Context(), transport, endpoint, projectGrantsTestRequest(), projectGrantsTestID)
			if !errors.Is(err, ErrUnavailable) || got != nil || calls != tc.wantCalls {
				t.Fatalf("scan budget did not fail closed: %v, %v, %d calls", got, err, calls)
			}
		})
	}
	t.Run("deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 0)
		defer cancel()
		transport := projectGrantsRoundTripFunc(func(*http.Request) (*http.Response, error) {
			t.Error("expired scan reached Kaname")
			return nil, ErrUnavailable
		})
		got, err := listProjectGrants(ctx, transport, endpoint, projectGrantsTestRequest(), projectGrantsTestID)
		if !errors.Is(err, ErrUnavailable) || got != nil {
			t.Fatalf("expired scan did not fail closed: %v, %v", got, err)
		}
	})
}
