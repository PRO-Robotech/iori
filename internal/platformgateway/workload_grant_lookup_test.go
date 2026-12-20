// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/proto"
)

const lookupTestQuery = "grantedByUserId=" + projectGrantsTestUser + "&serviceAccountId=" + routeTestSA + "&targetId=" + databaseTestSource + "&targetType=iori.database"

func lookupTestBinding() *iamv1.AccessBinding {
	grant := ioriclient.WorkloadProjectGrant(projectGrantsTestID, routeTestSA, "database", databaseTestSource)
	b := projectGrantsTestBinding()
	b.SubjectType, b.SubjectId, b.Subjects = "service_account", routeTestSA, []*iamv1.Subject{grant.Subject}
	b.RoleId = grant.RoleID
	b.GetTarget().GetResources().Resources = grant.Targets
	return b
}

func TestGatewayFindsOnlyExactWorkloadGrantFromCompleteScopedRead(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*iamv1.AccessBinding)
		status int
	}{
		{"active", nil, 200},
		{"pending", func(b *iamv1.AccessBinding) { b.Status = iamv1.AccessBinding_PENDING }, 200},
		{"revoked", func(b *iamv1.AccessBinding) { b.Status = iamv1.AccessBinding_REVOKED }, 404},
		{"different user", func(b *iamv1.AccessBinding) { b.GrantedByUserId = databaseTestOther }, 404},
		{"different service account", func(b *iamv1.AccessBinding) { b.Subjects[0].Id = "sva00000000000000009" }, 404},
		{"different physical source", func(b *iamv1.AccessBinding) {
			b.GetTarget().GetResources().GetResources()[0].Id = "db-" + strings.Repeat("a", 64)
		}, 404},
		{"incorrect role", func(b *iamv1.AccessBinding) { b.RoleId = ioriclient.ProjectGrantControllerRole }, 404},
		{"system binding", func(b *iamv1.AccessBinding) { b.System = true }, 404},
		{"foreign scope", func(b *iamv1.AccessBinding) { b.ScopeId = "prj00000000000000002" }, 503},
		{"later second match", nil, 409},
		{"unfinished page", nil, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			match := lookupTestBinding()
			if tc.change != nil {
				tc.change(match)
			}
			second := projectGrantsTestBinding()
			if tc.name == "later second match" {
				second = proto.CloneOf(match)
			}
			second.Id = "acb00000000000000019"
			next := projectGrantsTestToken(1, match.Id)
			pages := []string{projectGrantsTestPage(t, next, match), projectGrantsTestPage(t, "", second)}
			var calls atomic.Int32
			upstreams := proxyUpstreams(t, func(backend Backend, w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1) - 1
				q := r.URL.Query()
				if n > 1 || r.Method != http.MethodGet || backend != Catalog || r.URL.Path != bindingsByScopePath ||
					q.Get("scopeId") != projectGrantsTestID || q.Get("resourceId") != projectGrantsTestID || q.Has("grantedByUserId") ||
					r.Header.Get("Authorization") != projectGrantsTestBearer || q.Has("targetType") || n == 1 && q.Get("pageToken") != next {
					t.Error("unexpected upstream scope or request")
					w.WriteHeader(500)
					return
				}
				if tc.name == "unfinished page" && n == 1 {
					w.WriteHeader(503)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Set-Cookie", "private")
				_, _ = io.WriteString(w, pages[n])
			})
			catalog := policyUser()
			catalog.actor.SubjectID, catalog.actor.DirectAudience = "user:"+projectGrantsTestUser, projectGrantsTestOrigin
			g := testGateway(t, routeTestHosts, upstreams, (&Policy{catalog: catalog}).Authorize)
			r := projectGrantsTestRequest()
			r.URL.RawQuery = lookupTestQuery
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" {
				t.Fatalf("status %d, expected %d: %s", w.Code, tc.status, w.Body)
			}
			if tc.name != "foreign scope" && calls.Load() != 2 {
				t.Fatal("incomplete scan")
			}
			if tc.status == 200 {
				if strings.TrimSpace(w.Body.String()) != `{"bindingId":"`+routeTestBinding+`"}` {
					t.Fatalf("unexpected projection %s", w.Body)
				}
			} else if strings.Contains(w.Body.String(), routeTestBinding) || strings.Contains(w.Body.String(), second.Id) {
				t.Fatal("failed lookup disclosed a candidate")
			}
		})
	}
}

func TestGatewayWorkloadLookupRequiresVerifiedAuthorAndExactSelector(t *testing.T) {
	upstreams := proxyUpstreams(t, func(Backend, http.ResponseWriter, *http.Request) { t.Error("invalid lookup reached Kaname") })
	for _, tc := range []struct {
		name, query string
		status      int
	}{
		{"actor mismatch", lookupTestQuery, 403}, {"step up", lookupTestQuery, 401}, {"foreign audience", lookupTestQuery, 401},
		{"repeated", lookupTestQuery + "&targetType=iori.database", 400}, {"extra", lookupTestQuery + "&pageSize=1", 400},
		{"wrong target", strings.Replace(lookupTestQuery, "iori.database", "iori.secret", 1), 400},
		{"missing type", strings.Split(lookupTestQuery, "&targetType=")[0], 400},
		{"forged actor", strings.Replace(lookupTestQuery, "usr", "sva", 1), 400},
		{"encoded key", strings.Replace(lookupTestQuery, "targetType", "%74argetType", 1), 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			catalog := policyUser()
			catalog.actor.SubjectID, catalog.actor.DirectAudience = "user:"+projectGrantsTestUser, projectGrantsTestOrigin
			switch tc.name {
			case "actor mismatch":
				catalog.actor.SubjectID = "user:" + databaseTestOther
			case "step up":
				catalog.actor.Level = 1
			case "foreign audience":
				catalog.actor.DirectAudience = "https://other.test"
			}
			g := testGateway(t, routeTestHosts, upstreams, (&Policy{catalog: catalog}).Authorize)
			r := projectGrantsTestRequest()
			r.URL.RawQuery = tc.query
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code != tc.status || tc.name == "step up" && !strings.Contains(w.Header().Get("WWW-Authenticate"), `acr_values="2"`) {
				t.Fatalf("status %d, expected %d", w.Code, tc.status)
			}
		})
	}
}
