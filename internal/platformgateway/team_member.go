// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

const teamMemberRoute = "KanameCatalog_GetTeamMember"

var teamMembershipID = regexp.MustCompile("^mbr-" + resourceIDSuffix + "$")

// The public surface supports a single exact recipient. Require the canonical
// request produced by the CLI, including the second row as a duplicate guard.
func validTeamMemberRequest(r *http.Request, h http.Header) bool {
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(h.Values("Content-Encoding")) != 0 {
		return false
	}
	if origin := h.Values("Origin"); len(origin) > 0 && (len(origin) != 1 || origin[0] != "https://"+r.Host) {
		return false
	}
	user := teamMemberUserID(r.URL)
	if !ids.IsValid(user, "usr") || r.URL.RawQuery != (url.Values{"filter": {`userId="` + user + `"`}, "pageSize": {"2"}}).Encode() {
		return false
	}
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	var b [1]byte
	_, err := io.ReadFull(r.Body, b[:])
	return err == io.EOF
}

func teamMemberUserID(u *url.URL) string {
	return strings.TrimSuffix(strings.TrimPrefix(u.Query().Get("filter"), `userId="`), `"`)
}

func (p *upstreamProxy) serveTeamMember(w http.ResponseWriter, r *http.Request, route Route) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	target := *p.target
	target.Path, target.RawQuery = r.URL.Path, r.URL.RawQuery
	raw, err := readCatalogPage(ctx, p.transport.reads, &target, r, 64<<10)
	if err != nil {
		writeGatewayFailure(w, route, err)
		return
	}
	account := strings.TrimSuffix(strings.TrimPrefix(target.Path, "/iam/v1/accounts/"), "/memberships")
	data, err := projectTeamMember(raw, account, teamMemberUserID(&target))
	if err != nil {
		writeGatewayFailure(w, route, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func projectTeamMember(raw []byte, account, user string) ([]byte, error) {
	var page iamv1.ListMembershipsResponse
	if (protojson.UnmarshalOptions{RecursionLimit: 16}).Unmarshal(raw, &page) != nil || page.GetNextPageToken() != "" || len(page.GetMemberships()) > 1 {
		return nil, ErrUnavailable
	}
	var result iamv1.ListMembershipsResponse
	if len(page.GetMemberships()) == 1 {
		m := page.GetMemberships()[0]
		if m.GetAccountId() != account || m.GetUserId() != user || !teamMembershipID.MatchString(m.GetId()) ||
			(m.GetState() != iamv1.Membership_ACTIVE && m.GetState() != iamv1.Membership_PENDING) {
			return nil, ErrUnavailable
		}
		result.Memberships = []*iamv1.Membership{{Id: m.GetId(), AccountId: account, UserId: user, State: m.GetState()}}
	}
	return protojson.Marshal(&result)
}
