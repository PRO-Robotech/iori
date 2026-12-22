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
	"google.golang.org/protobuf/proto"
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

func TestGatewayProjectsOnlyInstalledServiceAccounts(t *testing.T) {
	accounts := ioriclient.ProjectGrantAccounts{ReaderID: "sva00000000000000001", ControllerID: "sva00000000000000002"}
	binding := func(id, subject string) *iamv1.AccessBinding {
		b := projectGrantsTestBinding()
		b.Id, b.RoleId = id, ioriclient.ProjectGrantViewerRole
		b.SubjectType, b.SubjectId = "service_account", subject
		b.Subjects = []*iamv1.Subject{{Type: iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT, Id: subject}}
		b.GetTarget().GetResources().Resources = []*iamv1.ResourceRef{{Type: projectGrantsScope, Id: projectGrantsTestID}}
		return b
	}
	reader := binding("acb00000000000000001", accounts.ReaderID)
	controller := binding("acb00000000000000002", accounts.ControllerID)
	other := binding("acb00000000000000003", "sva00000000000000003")
	page := projectGrantsTestPage(t, "", other, reader, controller)
	upstreams := proxyUpstreams(t, func(_ Backend, w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, page)
	})
	catalog := upstreams[Catalog]
	catalog.GrantAccounts = accounts
	upstreams[Catalog] = catalog
	g := testGateway(t, routeTestHosts, upstreams, allowProxyRequest)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, projectGrantsTestRequest())
	var list ioriclient.KanameProjectGrantList
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list.Grants) != 2 ||
		list.Grants[0].SubjectID != accounts.ReaderID || list.Grants[1].SubjectID != accounts.ControllerID ||
		strings.Contains(w.Body.String(), other.SubjectId) || strings.Contains(w.Body.String(), other.Id) {
		t.Fatalf("wrong installed project viewers: %d %s", w.Code, w.Body)
	}
	catalog.GrantAccounts.ControllerID = accounts.ReaderID
	upstreams[Catalog] = catalog
	if invalid, err := New(routeTestHosts, upstreams, proxyAuthorizerFunc(allowProxyRequest)); err == nil || invalid != nil {
		t.Fatal("gateway accepted a shared reader and controller ID")
	}
}

func TestGatewayProjectsProtectedObserverGrantWithExactPair(t *testing.T) {
	observer := projectGrantsTestBinding()
	observer.RoleId = ioriclient.ProjectGrantObserverRole
	observer.GrantedByUserId = "usr00000000000000002"
	observer.DeletionProtection = true
	observer.AccessLabels = nil
	app := &iamv1.ResourceRef{Type: "iori.application", Id: routeTestApplication}
	env := &iamv1.ResourceRef{Type: "iori.environment", Id: routeTestEnvironment}
	observer.GetTarget().GetResources().Resources = []*iamv1.ResourceRef{app, env}
	bindings := []*iamv1.AccessBinding{observer}
	for i, targets := range [][]*iamv1.ResourceRef{
		{app},
		{env, env},
		{app, {Type: "iori.environment", Id: routeTestApplication}},
		{app, env, {Type: projectGrantsScope, Id: projectGrantsTestID}},
	} {
		binding := proto.CloneOf(observer)
		binding.Id = "acb0000000000000002" + strconv.Itoa(i)
		binding.GetTarget().GetResources().Resources = targets
		bindings = append(bindings, binding)
	}
	page := projectGrantsTestPage(t, "", bindings...)
	upstreams := proxyUpstreams(t, func(backend Backend, w http.ResponseWriter, r *http.Request) {
		if backend != Catalog || r.Method != http.MethodGet || r.URL.Path != bindingsByScopePath ||
			r.Header.Get("Authorization") != projectGrantsTestBearer || r.URL.Query().Get("scopeId") != projectGrantsTestID {
			t.Error("observer grant request did not use the member's scoped Kaname list")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, page)
	})
	catalog := policyUser()
	catalog.actor.Level = 1
	catalog.actor.SubjectID = "user:" + projectGrantsTestUser
	g := testGateway(t, routeTestHosts, upstreams, (&Policy{catalog: catalog}).Authorize)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, projectGrantsTestRequest())
	var list ioriclient.KanameProjectGrantList
	want := ioriclient.KanameProjectGrantDetails{
		BindingID: observer.Id, ProjectID: projectGrantsTestID, RoleID: ioriclient.ProjectGrantObserverRole,
		SubjectType: "user", SubjectID: projectGrantsTestUser, TargetType: "resources", Status: "ACTIVE",
		Targets: []ioriclient.KanameProjectGrantTarget{{Type: app.Type, ID: app.Id}, {Type: env.Type, ID: env.Id}},
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &list) != nil ||
		!reflect.DeepEqual(list.Grants, []ioriclient.KanameProjectGrantDetails{want}) {
		t.Fatalf("unexpected observer projection: %d %s", w.Code, w.Body)
	}
}

func TestGatewayRejectsBroadOrUnverifiedProjectGrantRequests(t *testing.T) {
	upstreams := proxyUpstreams(t, func(Backend, http.ResponseWriter, *http.Request) {
		t.Error("unverified request reached an upstream")
	})
	g := testGateway(t, routeTestHosts, upstreams, func(context.Context, Route, *http.Request) (Authorization, error) {
		t.Error("invalid request reached the authorizer")
		return Authorization{}, ErrForbidden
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
			wantCalls := int32(2)
			if code == http.StatusForbidden {
				wantCalls++
			}
			if code == http.StatusTemporaryRedirect {
				want = http.StatusServiceUnavailable
			}
			if w.Code != want || calls.Load() != wantCalls || strings.Contains(w.Body.String(), routeTestBinding) ||
				strings.Contains(w.Body.String(), "private") || w.Header().Get("Location") != "" {
				t.Fatalf("failed page reached caller: %d, %d calls, %s", w.Code, calls.Load(), w.Body)
			}
		})
	}
}

func TestGatewayProjectGrantListPreservesKanameRateLimit(t *testing.T) {
	first := projectGrantsTestPage(t, projectGrantsTestToken(1, routeTestBinding), projectGrantsTestBinding())
	for _, tc := range []struct {
		name  string
		codes []int
	}{
		{"initial window", []int{http.StatusTooManyRequests}},
		{"terminal confirmation", []int{http.StatusOK, http.StatusForbidden, http.StatusTooManyRequests}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			upstreams := proxyUpstreams(t, func(_ Backend, w http.ResponseWriter, _ *http.Request) {
				index := int(calls.Add(1) - 1)
				if index >= len(tc.codes) {
					t.Error("unexpected read after rate limit")
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.codes[index])
				if tc.codes[index] == http.StatusOK {
					_, _ = io.WriteString(w, first)
				} else {
					_, _ = io.WriteString(w, `{"message":"private"}`)
				}
			})
			g := testGateway(t, routeTestHosts, upstreams, allowProxyRequest)
			w := httptest.NewRecorder()
			g.ServeHTTP(w, projectGrantsTestRequest())
			if w.Code != http.StatusTooManyRequests || calls.Load() != int32(len(tc.codes)) ||
				strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), routeTestBinding) {
				t.Fatalf("rate limit lost or leaked a partial result: %d, %d calls, %s", w.Code, calls.Load(), w.Body)
			}
		})
	}
}

func TestGatewayConfirmsGrantListAfterInvisibleLastPage(t *testing.T) {
	first, latest, unrelated := projectGrantsTestBinding(), projectGrantsTestBinding(), projectGrantsTestBinding()
	latest.Id, latest.Status = "acb00000000000000010", iamv1.AccessBinding_PENDING
	latest.GetTarget().GetResources().Resources[0].Id = "ien-1123456789abcdefg"
	unrelated.Id, unrelated.RoleId = "acb00000000000000011", "rol00000000000000001"
	firstToken := projectGrantsTestToken(1, first.Id)
	secondToken := projectGrantsTestToken(2, latest.Id)
	thirdToken := projectGrantsTestToken(3, unrelated.Id)
	fourthToken := projectGrantsTestToken(4, "acb00000000000000012")
	pages := []struct {
		token, body string
		size, code  int
	}{
		{"", projectGrantsTestPage(t, firstToken, first), 25, http.StatusOK},
		{firstToken, projectGrantsTestPage(t, secondToken, latest), 25, http.StatusOK},
		{secondToken, projectGrantsTestPage(t, thirdToken, unrelated), 25, http.StatusOK},
		{thirdToken, projectGrantsTestPage(t, fourthToken), 25, http.StatusOK},
		{fourthToken, `{"message":"private"}`, 25, http.StatusForbidden},
		{firstToken, projectGrantsTestPage(t, "", latest, unrelated), 100, http.StatusOK},
	}
	var calls atomic.Int32
	upstreams := proxyUpstreams(t, func(backend Backend, w http.ResponseWriter, r *http.Request) {
		index := int(calls.Add(1) - 1)
		if index >= len(pages) {
			t.Error("extra upstream exchange")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		page := pages[index]
		want := url.Values{
			"resourceType": {"project"}, "resourceId": {projectGrantsTestID},
			"scopeType": {"iam.project"}, "scopeId": {projectGrantsTestID}, "pageSize": {strconv.Itoa(page.size)},
		}
		if page.token != "" {
			want.Set("pageToken", page.token)
		}
		if backend != Catalog || r.Method != http.MethodGet || r.URL.Path != bindingsByScopePath ||
			!reflect.DeepEqual(r.URL.Query(), want) || r.ContentLength != 0 ||
			r.Header.Get("Authorization") != projectGrantsTestBearer || r.Header.Get("Origin") != projectGrantsTestOrigin {
			t.Errorf("incorrect native request for page %d", index+1)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(page.code)
		_, _ = io.WriteString(w, page.body)
	})
	g := testGateway(t, routeTestHosts, upstreams, allowProxyRequest)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, projectGrantsTestRequest())
	var list ioriclient.KanameProjectGrantList
	if w.Code != http.StatusOK || calls.Load() != int32(len(pages)) || json.Unmarshal(w.Body.Bytes(), &list) != nil ||
		len(list.Grants) != 2 || list.Grants[0].BindingID != first.Id || list.Grants[1].BindingID != latest.Id ||
		list.Grants[0].Status != "ACTIVE" || list.Grants[1].Status != "PENDING" {
		t.Fatalf("unexpected result after confirming the last page: %d, %d calls, %s", w.Code, calls.Load(), w.Body)
	}
	for _, private := range []string{firstToken, secondToken, thirdToken, fourthToken, unrelated.Id, "private"} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatalf("projection exposed upstream data: %s", w.Body)
		}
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

func TestListProjectGrantsRequiresMatchingTerminalWindow(t *testing.T) {
	endpoint := &url.URL{Scheme: "https", Host: "kaname.example.test:9098"}
	grant, unrelated, revoked, changed := projectGrantsTestBinding(), projectGrantsTestBinding(),
		projectGrantsTestBinding(), projectGrantsTestBinding()
	unrelated.Id, unrelated.RoleId = "acb00000000000000010", "rol00000000000000001"
	revoked.Status = iamv1.AccessBinding_REVOKED
	changed.Labels["email"] = "changed@example.invalid"
	token := projectGrantsTestToken(1, unrelated.Id)
	first := projectGrantsTestPage(t, token, grant, unrelated)
	for _, tc := range []struct {
		name, first, retry string
		firstCode          int
		wantCalls          int
	}{
		{"denied first page", "", "", http.StatusForbidden, 1},
		{"no preceding Iori grants", projectGrantsTestPage(t, token, unrelated), "", http.StatusOK, 2},
		{"continuation", first, projectGrantsTestPage(t, token, grant, unrelated), http.StatusOK, 3},
		{"Iori visibility withdrawn", first, projectGrantsTestPage(t, "", unrelated), http.StatusOK, 3},
		{"grant revoked", first, projectGrantsTestPage(t, "", revoked, unrelated), http.StatusOK, 3},
		{"other binding lost", first, projectGrantsTestPage(t, "", grant), http.StatusOK, 3},
		{"binding metadata changed", first, projectGrantsTestPage(t, "", changed, unrelated), http.StatusOK, 3},
		{"bindings reordered", first, projectGrantsTestPage(t, "", unrelated, grant), http.StatusOK, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			transport := projectGrantsRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				switch calls {
				case 1:
					response := projectGrantsTestResponse(tc.first)
					response.StatusCode = tc.firstCode
					return response, nil
				case 2:
					response := projectGrantsTestResponse("")
					response.StatusCode = http.StatusForbidden
					return response, nil
				case 3:
					if r.URL.Query().Get("pageSize") != "50" || r.URL.Query().Has("pageToken") {
						t.Fatal("confirmation did not restart the first window")
					}
					return projectGrantsTestResponse(tc.retry), nil
				default:
					t.Fatal("extra upstream exchange")
					return nil, ErrUnavailable
				}
			})
			got, err := listProjectGrants(t.Context(), transport, endpoint, projectGrantsTestRequest(), projectGrantsTestID, ioriclient.ProjectGrantAccounts{})
			if !errors.Is(err, ErrForbidden) || got != nil || calls != tc.wantCalls {
				t.Fatalf("unconfirmed list returned %v, %v, %d calls", got, err, calls)
			}
		})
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
			got, err := listProjectGrants(t.Context(), transport, endpoint, projectGrantsTestRequest(), projectGrantsTestID, ioriclient.ProjectGrantAccounts{})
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
			got, err := listProjectGrants(t.Context(), transport, endpoint, projectGrantsTestRequest(), projectGrantsTestID, ioriclient.ProjectGrantAccounts{})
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
		got, err := listProjectGrants(ctx, transport, endpoint, projectGrantsTestRequest(), projectGrantsTestID, ioriclient.ProjectGrantAccounts{})
		if !errors.Is(err, ErrUnavailable) || got != nil {
			t.Fatalf("expired scan did not fail closed: %v, %v", got, err)
		}
	})
}

func TestListProjectGrantsConfirmationUsesExistingScanBudgets(t *testing.T) {
	endpoint := &url.URL{Scheme: "https", Host: "kaname.example.test:9098"}
	grant := projectGrantsTestBinding()
	for _, tc := range []struct {
		name                          string
		pages, grantPage, confirmSize int
		wantErr                       error
	}{
		{"complete window at native maximum", 39, 1, kanameBindingPageLimit, nil},
		{"invisible suffix beyond native maximum", 40, 1, 0, ErrForbidden},
		{"exchange budget exhausted", projectGrantsMaxPages - 1, projectGrantsMaxPages - 1, 0, ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			transport := projectGrantsRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				switch {
				case calls <= tc.pages:
					token := projectGrantsTestToken(calls, grant.Id)
					if calls == tc.grantPage {
						return projectGrantsTestResponse(projectGrantsTestPage(t, token, grant)), nil
					}
					return projectGrantsTestResponse(projectGrantsTestPage(t, token)), nil
				case calls == tc.pages+1:
					response := projectGrantsTestResponse("")
					response.StatusCode = http.StatusForbidden
					return response, nil
				case calls == tc.pages+2 && tc.confirmSize > 0:
					if r.URL.Query().Get("pageSize") != strconv.Itoa(tc.confirmSize) {
						t.Fatal("confirmation exceeded the native window")
					}
					return projectGrantsTestResponse(projectGrantsTestPage(t, "", grant)), nil
				default:
					t.Fatal("confirmation exceeded the scan budget")
					return nil, ErrUnavailable
				}
			})
			got, err := listProjectGrants(t.Context(), transport, endpoint, projectGrantsTestRequest(), projectGrantsTestID, ioriclient.ProjectGrantAccounts{})
			if tc.wantErr == nil {
				if err != nil || len(got) != 1 || got[0].BindingID != grant.Id || calls != tc.pages+2 {
					t.Fatalf("bounded confirmation did not return the grant: %v, %v, %d calls", got, err, calls)
				}
			} else if !errors.Is(err, tc.wantErr) || got != nil || calls != tc.pages+1 {
				t.Fatalf("scan budget did not fail closed: %v, %v, %d calls", got, err, calls)
			}
		})
	}
	t.Run("bytes left for confirmation", func(t *testing.T) {
		const pages = projectGrantsTotalBytes / projectGrantsPageBytes
		calls := 0
		transport := projectGrantsRoundTripFunc(func(*http.Request) (*http.Response, error) {
			calls++
			switch {
			case calls < pages:
				body := projectGrantsTestPage(t, projectGrantsTestToken(calls, grant.Id))
				return projectGrantsTestResponse(body + strings.Repeat(" ", projectGrantsPageBytes-len(body))), nil
			case calls == pages:
				body := projectGrantsTestPage(t, projectGrantsTestToken(calls, grant.Id), grant)
				return projectGrantsTestResponse(body + strings.Repeat(" ", projectGrantsPageBytes-len(body)-32)), nil
			case calls == pages+1:
				response := projectGrantsTestResponse("")
				response.StatusCode = http.StatusForbidden
				return response, nil
			case calls == pages+2:
				return projectGrantsTestResponse(projectGrantsTestPage(t, "", grant)), nil
			default:
				t.Fatal("extra upstream exchange after confirmation reached the byte limit")
				return nil, ErrUnavailable
			}
		})
		got, err := listProjectGrants(t.Context(), transport, endpoint, projectGrantsTestRequest(), projectGrantsTestID, ioriclient.ProjectGrantAccounts{})
		if !errors.Is(err, ErrUnavailable) || got != nil || calls != pages+2 {
			t.Fatalf("confirmation bypassed cumulative byte limit: %v, %v, %d calls", got, err, calls)
		}
	})
	t.Run("context canceled before confirmation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		calls := 0
		transport := projectGrantsRoundTripFunc(func(*http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return projectGrantsTestResponse(projectGrantsTestPage(t, projectGrantsTestToken(1, grant.Id), grant)), nil
			}
			cancel()
			response := projectGrantsTestResponse("")
			response.StatusCode = http.StatusForbidden
			return response, nil
		})
		got, err := listProjectGrants(ctx, transport, endpoint, projectGrantsTestRequest(), projectGrantsTestID, ioriclient.ProjectGrantAccounts{})
		if !errors.Is(err, ErrUnavailable) || got != nil || calls != 2 {
			t.Fatalf("confirmation used canceled context: %v, %v, %d calls", got, err, calls)
		}
	})
}
