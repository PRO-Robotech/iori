// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

// The SDK bounds page tokens to 2048 bytes, leaving room for other parameters.
const maxPortalReadQueryBytes = 4 << 10

// PortalReadDispatcher admits the fixed set of local SDK reads. The embedded
// API and the Gateway each install their own transport when starting up.
type PortalReadDispatcher struct {
	hosts   Hosts
	policy  *Policy
	api     http.Handler
	gateway *Gateway
}

func NewPortalReadDispatcher(origin string, authority access.Authority, api http.Handler) (*PortalReadDispatcher, error) {
	normalized, err := ioriclient.NormalizeOrigin(origin)
	if err != nil || normalized != origin || authority == nil || api == nil {
		return nil, errors.New("embedded portal reads require an exact HTTPS origin, public authority and API handler")
	}
	return &PortalReadDispatcher{
		hosts: Hosts{Primary: strings.TrimPrefix(origin, "https://")}, policy: NewPolicy(authority, nil), api: api,
	}, nil
}

func (d *PortalReadDispatcher) RoundTrip(r *http.Request) (*http.Response, error) {
	if r == nil {
		return nil, ErrInvalidRequest
	}
	if r.Body != nil && r.Body != http.NoBody {
		_ = r.Body.Close()
		return nil, ErrInvalidRequest
	}
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	if r.Method != http.MethodGet || r.URL == nil || r.URL.Scheme != "https" ||
		r.URL.Host != d.hosts.Primary || r.Host != d.hosts.Primary || r.RequestURI != "" ||
		r.URL.User != nil || r.URL.Opaque != "" || r.URL.RawPath != "" || r.URL.ForceQuery ||
		r.URL.Fragment != "" || r.URL.RawFragment != "" || len(r.URL.RawQuery) > maxPortalReadQueryBytes ||
		r.ContentLength != 0 || r.GetBody != nil || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
		return nil, ErrInvalidRequest
	}

	uri := &url.URL{Path: r.URL.Path, RawQuery: r.URL.RawQuery}
	forward := (&http.Request{
		Method: http.MethodGet, URL: uri, Host: d.hosts.Primary, RequestURI: uri.RequestURI(),
		Body: http.NoBody, Header: make(http.Header),
	}).WithContext(r.Context())
	route, ok := Match(d.hosts, forward)
	if !ok || route.Backend != Iori || !route.Protected {
		return nil, ErrNotFound
	}
	if err := bindPortalRead(&route, uri.RawQuery); err != nil {
		return nil, err
	}

	reply := &portalReadReply{header: make(http.Header)}
	d.dispatch(reply, route, r, forward)
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	if reply.overflow || reply.code < 200 || reply.code > 599 {
		return nil, ErrUnavailable
	}
	return &http.Response{
		StatusCode: reply.code, Header: reply.committed, ContentLength: int64(reply.body.Len()),
		Body: io.NopCloser(bytes.NewReader(reply.body.Bytes())),
	}, nil
}

func bindPortalRead(route *Route, rawQuery string) error {
	var keys []string
	var required bool
	switch route.Name {
	case "ApplicationService_List", "EnvironmentService_List", "EnvironmentService_ListSpecRevisions", "EnvironmentService_GetRevisionStatus":
		if _, err := url.ParseQuery(rawQuery); err != nil {
			return ErrInvalidRequest
		}
		return nil
	case applicationMetricsRoute:
		if !route.bindApplicationMetrics(rawQuery) {
			return ErrInvalidRequest
		}
		return nil
	case "EnvironmentService_Get", workloadUsageRoute, "DatabaseOrderStatus_Read":
		if rawQuery != "" {
			return ErrInvalidRequest
		}
		return nil
	case "EnvironmentService_ListAuditEvents":
		keys = []string{"pageSize", "pageToken"}
	case "IngressLogs_Read", "ApplicationLogs_Read", "BuildLogs_Read":
		keys, required = []string{"start", "end", "limit"}, true
	case "DatabaseLogs_Read":
		keys, required = []string{"start", "end", "limit", "database"}, true
	case "DatabaseMetrics_Read":
		keys, required = []string{"start", "end"}, true
	default:
		return ErrNotFound
	}
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return ErrInvalidRequest
	}
	for _, key := range keys {
		switch values := query[key]; {
		case len(values) == 1 && values[0] != "":
			delete(query, key)
		case len(values) == 0 && !required:
		default:
			return ErrInvalidRequest
		}
	}
	if len(query) != 0 {
		return ErrInvalidRequest
	}
	return nil
}

func (d *PortalReadDispatcher) dispatch(w http.ResponseWriter, route Route, original, forward *http.Request) {
	headers, err := gatewayHeaders(route, original)
	if err != nil {
		writeGatewayFailure(w, route, err)
		return
	}
	if route.Name == applicationMetricsRoute && !emptyRequestBody(original, headers) {
		writeGatewayFailure(w, route, ErrInvalidRequest)
		return
	}
	// The SDK prepares the server-side credential and the opted-in preference.
	copyHeaders(forward.Header, headers, "Accept", "Authorization", "Prefer")
	if d.gateway != nil && !boundBrowserRead(route, forward) {
		writeGatewayFailure(w, route, ErrForbidden)
		return
	}
	ctx := access.WithTraceID(forward.Context(), rand.Text())
	admission, err := authorizeRequest(ctx, d.policy, route, forward)
	if err != nil {
		writeGatewayFailure(w, route, err)
		return
	}
	// A metrics visibility lookup uses an authenticated Gateway connection.
	// Only an exact grant may reach the API through this in-process dispatcher.
	if route.Name == applicationMetricsRoute && admission.outcome != permissionConfirmed {
		writeGatewayFailure(w, route, ErrForbidden)
		return
	}
	if ctx.Err() != nil {
		return
	}
	if d.gateway == nil {
		d.api.ServeHTTP(w, forward)
		return
	}
	if err := d.gateway.attachMetricsProof(ctx, route, admission, forward); err != nil {
		writeGatewayFailure(w, route, err)
		return
	}
	forward.Header.Set(browserProfileHeader, browserProfileValue)
	forward = forward.WithContext(context.WithValue(forward.Context(), requestRouteKey{}, route))
	d.gateway.upstreams[Iori].ServeHTTP(w, forward)
}

type portalReadReply struct {
	header, committed http.Header
	body              bytes.Buffer
	code              int
	overflow          bool
}

func (w *portalReadReply) Header() http.Header { return w.header }

func (w *portalReadReply) WriteHeader(code int) {
	if w.code != 0 {
		return
	}
	w.code = code
	w.committed = make(http.Header)
	copyHeaders(w.committed, w.header.Clone(), "Cache-Control", "Content-Type", "Retry-After", "WWW-Authenticate", "X-Request-Id")
}

func (w *portalReadReply) Write(data []byte) (int, error) {
	if w.code == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.overflow || len(data) > ioriclient.MaxResponseBytes-w.body.Len() {
		w.overflow = true
		return 0, ErrUnavailable
	}
	return w.body.Write(data)
}
