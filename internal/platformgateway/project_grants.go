// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	projectGrantsRoute  = "KanameCatalog_ListProjectGrants"
	projectGrantsPrefix = "/iam/v1/projects/"
	projectGrantsSuffix = "/ioriGrants"
	bindingsByScopePath = accessBindings + ":listByScope"

	projectGrantsScope      = "iam.project"
	projectGrantsPageSize   = 25
	projectGrantsMaxPages   = 100
	projectGrantsPageBytes  = 2 << 20
	projectGrantsTotalBytes = 16 << 20
	projectGrantsDeadline   = 10 * time.Second
)

func validProjectGrantsRequest(r *http.Request, headers http.Header) bool {
	origin := headers.Values("Origin")
	if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 ||
		len(origin) != 1 || origin[0] != "https://"+r.Host {
		return false
	}
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	// A bodyless HTTP/2 request can carry a reader at EOF.
	var firstByte [1]byte
	_, err := io.ReadFull(r.Body, firstByte[:])
	return err == io.EOF
}

func (p *upstreamProxy) serveProjectGrants(w http.ResponseWriter, r *http.Request, route Route) {
	ctx, cancel := context.WithTimeout(r.Context(), projectGrantsDeadline)
	defer cancel()
	projectID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, projectGrantsPrefix), projectGrantsSuffix)
	grants, err := listProjectGrants(ctx, p.transport.reads, p.target, r, projectID)
	if err != nil {
		writeGatewayFailure(w, route, err)
		return
	}
	grants = slices.DeleteFunc(grants, func(grant ioriclient.KanameProjectGrantDetails) bool {
		return !p.grantAccounts.Allows(grant)
	})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(ioriclient.KanameProjectGrantList{Grants: grants})
}

func listProjectGrants(ctx context.Context, transport http.RoundTripper, target *url.URL, caller *http.Request,
	projectID string,
) ([]ioriclient.KanameProjectGrantDetails, error) {
	// Kaname checks project viewer using the legacy pair and resolves the list
	// scope using the dotted pair. Both are derived from the same path segment.
	query := url.Values{
		"resourceType": {"project"}, "resourceId": {projectID},
		"scopeType": {projectGrantsScope}, "scopeId": {projectID},
		"pageSize": {strconv.Itoa(projectGrantsPageSize)},
	}
	endpoint := *target
	endpoint.Path = bindingsByScopePath
	grants := make([]ioriclient.KanameProjectGrantDetails, 0)
	seenBindings := make(map[string]bool)
	remaining := projectGrantsTotalBytes
	var previous *pagetoken.Cursor
	for range projectGrantsMaxPages {
		if ctx.Err() != nil || remaining == 0 {
			return nil, ErrUnavailable
		}
		endpoint.RawQuery = query.Encode()
		page, size, err := readProjectGrantsPage(ctx, transport, &endpoint, caller, min(remaining, projectGrantsPageBytes))
		if err != nil {
			return nil, err
		}
		remaining -= size
		for _, binding := range page.GetAccessBindings() {
			id := binding.GetId()
			if binding.GetScopeType() != projectGrantsScope || binding.GetScopeId() != projectID ||
				!ids.IsValid(id, "acb") || seenBindings[id] {
				return nil, ErrUnavailable
			}
			seenBindings[id] = true
			if grant, err := ioriclient.ProjectGrantDetails(binding, projectID, id); err == nil {
				grants = append(grants, grant)
			}
		}
		if ctx.Err() != nil {
			return nil, ErrUnavailable
		}
		token := page.GetNextPageToken()
		if token == "" {
			return grants, nil
		}
		cursor, err := verifyProjectGrantsCursor(token, previous)
		if err != nil {
			return nil, err
		}
		// The cursor can identify an unrelated or invisible binding. Keep it
		// inside the gateway even when the filtered page was empty.
		previous = cursor
		query.Set("pageToken", token)
	}
	return nil, ErrUnavailable
}

func verifyProjectGrantsCursor(token string, previous *pagetoken.Cursor) (*pagetoken.Cursor, error) {
	if len(token) > 128 {
		return nil, ErrUnavailable
	}
	cursor, ok := pagetoken.Decode(token)
	if !ok || cursor == nil || !ids.IsValid(cursor.ID, "acb") || pagetoken.Encode(*cursor) != token {
		return nil, ErrUnavailable
	}
	if previous != nil && (cursor.CreatedAt.Before(previous.CreatedAt) ||
		cursor.CreatedAt.Equal(previous.CreatedAt) && cursor.ID <= previous.ID) {
		return nil, ErrUnavailable
	}
	return cursor, nil
}

func readProjectGrantsPage(ctx context.Context, transport http.RoundTripper, endpoint *url.URL, caller *http.Request,
	limit int,
) (*iamv1.ListAccessBindingsResponse, int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, 0, ErrUnavailable
	}
	request.Host = caller.Host
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", caller.Header.Get("Authorization"))
	request.Header.Set("Origin", caller.Header.Get("Origin"))
	response, err := transport.RoundTrip(request)
	if err != nil {
		return nil, 0, ErrUnavailable
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return nil, 0, ErrUnauthorized
	case http.StatusForbidden:
		return nil, 0, ErrForbidden
	case http.StatusNotFound:
		return nil, 0, ErrNotFound
	default:
		return nil, 0, ErrUnavailable
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || response.Header.Get("Content-Encoding") != "" || response.ContentLength > int64(limit) {
		return nil, 0, ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil || len(raw) > limit {
		return nil, 0, ErrUnavailable
	}
	var page iamv1.ListAccessBindingsResponse
	if err := (protojson.UnmarshalOptions{RecursionLimit: 32}).Unmarshal(raw, &page); err != nil ||
		len(page.GetRecords()) != 0 || len(page.GetAccessBindings()) > projectGrantsPageSize {
		return nil, 0, ErrUnavailable
	}
	return &page, len(raw), nil
}
