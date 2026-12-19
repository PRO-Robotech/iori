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

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	teamAccountID   = "acc00000000000000001"
	teamMemberPath  = "/iam/v1/accounts/" + teamAccountID + "/memberships"
	teamMemberQuery = "?filter=userId%3D%22" + projectGrantsTestUser + "%22&pageSize=2"
	teamMemberJSON  = `{"id":"mbr-00000000000000001","accountId":"` + teamAccountID + `","userId":"` + projectGrantsTestUser + `","state":"ACTIVE","accountName":"private","invitedBy":"usr00000000000000002"}`
)

func TestTeamMemberProjectsOnlyExactAuthorizedResult(t *testing.T) {
	var calls atomic.Int32
	upstreams := proxyUpstreams(t, func(backend Backend, w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if backend != Catalog || r.Method != "GET" || r.URL.RequestURI() != teamMemberPath+teamMemberQuery ||
			r.Header.Get("Authorization") != projectGrantsTestBearer || r.Header.Get("Cookie") != "" || r.Header.Get("X-Kacho-Principal-Id") != "" {
			t.Error("unexpected membership lookup")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "untrusted")
		_, _ = io.WriteString(w, `{"memberships":[`+teamMemberJSON+`]}`)
	})
	authority := policyUser()
	authority.actor.Level, authority.allowObject, authority.allow = 1, "account:"+teamAccountID, "viewer"
	g := testGateway(t, routeTestHosts, upstreams, (&Policy{catalog: authority}).Authorize)
	request := func(query, body string) *httptest.ResponseRecorder {
		r := gatewayTestRequest("GET", routeTestHosts.Kaname, teamMemberPath+query, strings.NewReader(body))
		r.Header.Set("Authorization", projectGrantsTestBearer)
		r.Header.Set("Cookie", "untrusted")
		r.Header.Set("X-Kacho-Principal-Id", "untrusted")
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w
	}
	w := request(teamMemberQuery, "")
	var page iamv1.ListMembershipsResponse
	if w.Code != 200 || protojson.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Memberships) != 1 ||
		page.Memberships[0].UserId != projectGrantsTestUser || page.Memberships[0].State != iamv1.Membership_ACTIVE ||
		strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "invitedBy") || strings.Contains(w.Body.String(), "accountName") || w.Header().Get("Set-Cookie") != "" ||
		w.Header().Get("Cache-Control") != "no-store" || len(authority.queries) != 1 || authority.queries[0] != "account:"+teamAccountID+"#viewer" {
		t.Fatalf("unexpected member projection %d %s", w.Code, w.Body)
	}
	for _, query := range []string{"", "?pageSize=2", teamMemberQuery + "&pageToken=other", teamMemberQuery + "&pageSize=2", strings.Replace(teamMemberQuery, "usr", "sva", 1), strings.Replace(teamMemberQuery, "=2", "=25", 1)} {
		if w := request(query, ""); w.Code != 400 {
			t.Fatalf("broad lookup returned %d", w.Code)
		}
	}
	if w := request(teamMemberQuery, "{}"); w.Code != 400 {
		t.Fatalf("lookup with body returned %d", w.Code)
	}
	authority.allow = ""
	if w := request(teamMemberQuery, ""); w.Code != 403 || calls.Load() != 1 {
		t.Fatal("unverified query reached Kaname")
	}
}

func TestTeamMemberRejectsInconsistentUpstream(t *testing.T) {
	for _, raw := range []string{
		`{"memberships":[` + teamMemberJSON + "," + teamMemberJSON + `]}`,
		`{"memberships":[],"nextPageToken":"more"}`,
		`{"memberships":[` + strings.Replace(teamMemberJSON, teamAccountID, "acc00000000000000003", 1) + `]}`,
		`{"memberships":[` + strings.Replace(teamMemberJSON, projectGrantsTestUser, "usr00000000000000003", 1) + `]}`,
		`{"memberships":[` + strings.Replace(teamMemberJSON, "mbr-", "mbr", 1) + `]}`,
		`{"memberships":[` + strings.Replace(teamMemberJSON, "ACTIVE", "STATE_UNSPECIFIED", 1) + `]}`,
	} {
		if result, err := projectTeamMember([]byte(raw), teamAccountID, projectGrantsTestUser); err == nil || result != nil {
			t.Error("unverified membership exposed")
		}
	}
}

func TestTeamWritesOnlySelfServiceNameAndStandaloneInvitation(t *testing.T) {
	const account = "/iam/v1/accounts"
	const invite = "/iam/v1/memberships"
	const newAccount = `{"name":"team-dev"}`
	const invitation = `{"accountId":"` + teamAccountID + `","email":"reader@example.test"}`
	var calls atomic.Int32
	upstreams := proxyUpstreams(t, func(backend Backend, w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, e := io.ReadAll(r.Body)
		if e != nil || backend != Catalog || r.Method != "POST" || r.Header.Get("Authorization") != projectGrantsTestBearer ||
			!((r.URL.RequestURI() == invite && string(body) == invitation) || (r.URL.RequestURI() == account && string(body) == newAccount)) {
			t.Error("unauthorized team mutation")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{}")
	})
	for _, tc := range []struct {
		path, body string
		code       int
	}{
		{account, newAccount, 200}, {invite, invitation, 200},
		{account, `{"name":"personal-cloud-private"}`, 400},
		{account, `{"name":"team-dev","ownerUserId":"usr00000000000000002"}`, 400},
		{account, `{"name":"team-dev","labels":{"unexpected":"present"}}`, 400},
		{account + "?name=other", newAccount, 400},
		{invite, `{"accountId":"` + teamAccountID + `"}`, 400},
		{invite, strings.TrimSuffix(invitation, "}") + `,"roleId":"rol00000000000000001","projectId":"prj00000000000000001"}`, 400},
		{invite + "?roleId=other", invitation, 400},
	} {
		authority := policyUser()
		authority.allow, authority.allowObject = "editor", "account:"+teamAccountID
		g := testGateway(t, routeTestHosts, upstreams, (&Policy{catalog: authority}).Authorize)
		r := gatewayTestRequest("POST", routeTestHosts.Kaname, tc.path, strings.NewReader(tc.body))
		r.Header.Set("Authorization", projectGrantsTestBearer)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Errorf("%s got %d want %d", tc.path, w.Code, tc.code)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("got %d writes", calls.Load())
	}
}
