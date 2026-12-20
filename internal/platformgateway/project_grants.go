// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"encoding/json"
	"errors"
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
	"google.golang.org/protobuf/proto"
)

const (
	projectGrantsRoute  = "KanameCatalog_ListProjectGrants"
	projectGrantsPrefix = "/iam/v1/projects/"
	projectGrantsSuffix = "/ioriGrants"
	bindingsByScopePath = accessBindings + ":listByScope"

	projectGrantsScope      = "iam.project"
	projectGrantsPageSize   = 25
	kanameBindingPageLimit  = 1000
	projectGrantsMaxPages   = 100
	projectGrantsPageBytes  = 2 << 20
	projectGrantsTotalBytes = 16 << 20
	projectGrantsDeadline   = 10 * time.Second
)

func validProjectGrantsRequest(r *http.Request, headers http.Header) bool {
	origin := headers.Values("Origin")
	if len(headers.Values("Content-Encoding")) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 ||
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

var errMultipleWorkloadGrants = errors.New("multiple matching workload grants")

func projectGrantsID(r *http.Request) string {
	return strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, projectGrantsPrefix), projectGrantsSuffix)
}

func (p *upstreamProxy) serveProjectGrants(w http.ResponseWriter, r *http.Request, route Route) {
	ctx, cancel := context.WithTimeout(r.Context(), projectGrantsDeadline)
	defer cancel()
	projectID := projectGrantsID(r)
	if lookup := route.workloadGrant; lookup != nil {
		// Always exhaust the authorized pages, including the terminal page.
		// A single match on a partial listing cannot identify the binding.
		matches, err := scanProjectGrants(ctx, p.transport.reads, p.target, r, projectID,
			func(b *iamv1.AccessBinding) (ioriclient.KanameProjectGrantDetails, bool) {
				return ioriclient.KanameProjectGrantDetails{BindingID: b.GetId()}, lookup.LiveBinding(b)
			})
		switch {
		case err != nil:
			writeGatewayFailure(w, route, err)
		case len(matches) == 0:
			writeGatewayFailure(w, route, ErrNotFound)
		case len(matches) > 1:
			writeGatewayFailure(w, route, errMultipleWorkloadGrants)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(ioriclient.WorkloadGrantMatch{BindingID: matches[0].BindingID})
		}
		return
	}
	grants, err := listProjectGrants(ctx, p.transport.reads, p.target, r, projectID, p.grantAccounts)
	if err != nil {
		writeGatewayFailure(w, route, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(ioriclient.KanameProjectGrantList{Grants: grants})
}

func listProjectGrants(ctx context.Context, transport http.RoundTripper, target *url.URL, caller *http.Request,
	projectID string, accounts ioriclient.ProjectGrantAccounts,
) ([]ioriclient.KanameProjectGrantDetails, error) {
	return scanProjectGrants(ctx, transport, target, caller, projectID, func(b *iamv1.AccessBinding) (ioriclient.KanameProjectGrantDetails, bool) {
		grant, err := ioriclient.ProjectGrantDetails(b, projectID, b.GetId())
		return grant, err == nil && accounts.Allows(grant)
	})
}

func scanProjectGrants(ctx context.Context, transport http.RoundTripper, target *url.URL, caller *http.Request,
	projectID string, project func(*iamv1.AccessBinding) (ioriclient.KanameProjectGrantDetails, bool),
) ([]ioriclient.KanameProjectGrantDetails, error) {
	// Kaname checks project viewer using the legacy pair and resolves the list
	// scope using the dotted pair. Both are derived from the same path segment.
	query := url.Values{
		"resourceType": {"project"}, "resourceId": {projectID},
		"scopeType": {projectGrantsScope}, "scopeId": {projectID},
	}
	endpoint := *target
	endpoint.Path = bindingsByScopePath
	remainingBytes := projectGrantsTotalBytes
	remainingReads := projectGrantsMaxPages
	readPage := func(token string, pageSize int) (*iamv1.ListAccessBindingsResponse, error) {
		if ctx.Err() != nil || remainingBytes == 0 || remainingReads == 0 {
			return nil, ErrUnavailable
		}
		remainingReads--
		query.Set("pageSize", strconv.Itoa(pageSize))
		if token == "" {
			query.Del("pageToken")
		} else {
			query.Set("pageToken", token)
		}
		endpoint.RawQuery = query.Encode()
		page, size, err := readProjectGrantsPage(ctx, transport, &endpoint, caller,
			pageSize, min(remainingBytes, projectGrantsPageBytes))
		remainingBytes -= size
		return page, err
	}
	grants := make([]ioriclient.KanameProjectGrantDetails, 0)
	seenBindings := make(map[string]bool)
	var previous *pagetoken.Cursor
	var token string
	var window struct {
		startPage  int
		startToken string
		bindings   []*iamv1.AccessBinding
	}
	for pageNumber := range projectGrantsMaxPages {
		page, err := readPage(token, projectGrantsPageSize)
		if errors.Is(err, ErrForbidden) && len(window.bindings) != 0 {
			// ListByScope can deny a viewer's final page when none of its rows
			// are visible. A single wider read can prove completion by including
			// the last page with an Iori grant and the whole remaining scope.
			pageSize := (pageNumber - window.startPage + 1) * projectGrantsPageSize
			if pageSize > kanameBindingPageLimit {
				return nil, ErrForbidden
			}
			last, err := readPage(window.startToken, pageSize)
			if err != nil {
				return nil, err
			}
			if last.GetNextPageToken() != "" || !slices.EqualFunc(window.bindings, last.GetAccessBindings(),
				func(before, after *iamv1.AccessBinding) bool { return proto.Equal(before, after) }) {
				return nil, ErrForbidden
			}
			if ctx.Err() != nil {
				return nil, ErrUnavailable
			}
			return grants, nil
		}
		if err != nil {
			return nil, err
		}
		before := len(grants)
		for _, binding := range page.GetAccessBindings() {
			id := binding.GetId()
			if binding.GetScopeType() != projectGrantsScope || binding.GetScopeId() != projectID ||
				!ids.IsValid(id, "acb") || seenBindings[id] {
				return nil, ErrUnavailable
			}
			seenBindings[id] = true
			if grant, ok := project(binding); ok {
				grants = append(grants, grant)
			}
		}
		if ctx.Err() != nil {
			return nil, ErrUnavailable
		}
		next := page.GetNextPageToken()
		if next == "" {
			return grants, nil
		}
		cursor, err := verifyProjectGrantsCursor(next, previous)
		if err != nil {
			return nil, err
		}
		if len(grants) > before {
			window.startPage = pageNumber
			window.startToken = token
			window.bindings = page.GetAccessBindings()
		} else if len(window.bindings) != 0 {
			window.bindings = append(window.bindings, page.GetAccessBindings()...)
		}
		// The cursor can identify an unrelated or invisible binding. Keep it
		// inside the gateway even when the filtered page was empty.
		previous = cursor
		token = next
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
	pageSize, limit int,
) (*iamv1.ListAccessBindingsResponse, int, error) {
	raw, err := readCatalogPage(ctx, transport, endpoint, caller, limit)
	if err != nil {
		return nil, 0, err
	}
	var page iamv1.ListAccessBindingsResponse
	if err := (protojson.UnmarshalOptions{RecursionLimit: 32}).Unmarshal(raw, &page); err != nil ||
		len(page.GetRecords()) != 0 || len(page.GetAccessBindings()) > pageSize {
		return nil, 0, ErrUnavailable
	}
	return &page, len(raw), nil
}

func readCatalogPage(ctx context.Context, transport http.RoundTripper, endpoint *url.URL, caller *http.Request, limit int) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	request.Host = caller.Host
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", caller.Header.Get("Authorization"))
	if origin := caller.Header.Get("Origin"); origin != "" {
		request.Header.Set("Origin", origin)
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return nil, ErrUnauthorized
	case http.StatusForbidden:
		return nil, ErrForbidden
	case http.StatusNotFound:
		return nil, ErrNotFound
	case http.StatusTooManyRequests:
		return nil, ErrRateLimited
	default:
		return nil, ErrUnavailable
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || response.Header.Get("Content-Encoding") != "" || response.ContentLength > int64(limit) {
		return nil, ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil || len(raw) > limit {
		return nil, ErrUnavailable
	}
	return raw, nil
}
