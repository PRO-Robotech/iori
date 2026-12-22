// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/cliportal/portalroute"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
)

// BrowserAPI mounts the private session endpoint and selects the browser
// credential profile only on admitted SDK reads from the installed Gateway.
// The profile ID and the OAuth audience come from the API's own installation.
func BrowserAPI(profile cliportal.BrowserProfile, sessions, public http.Handler, accepting func() bool) (http.Handler, error) {
	origin, clientID := profile.Binding.Audience, profile.Binding.ClientID
	if !gatewayOAuthID.MatchString(clientID) || !cliportal.DistinctBrowserHost(profile.Session.PortalOrigin, origin, profile.Binding.Issuer) ||
		sessions == nil || public == nil || accepting == nil {
		return nil, errors.New("invalid browser API binding")
	}
	hosts := Hosts{Primary: strings.TrimPrefix(origin, "https://")}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		marker := r.Header.Values(browserProfileHeader)
		storage := r.URL.Path == cliportal.BrowserSessionStoragePath
		if !storage && len(marker) == 0 {
			public.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if !metricsgrant.ClientPeer(r.TLS, metricsgrant.GatewayCaller, time.Now()) ||
			r.URL.Scheme != "" || r.URL.Host != "" || r.URL.RawPath != "" || r.URL.User != nil || r.URL.Opaque != "" ||
			r.URL.ForceQuery || r.URL.Fragment != "" || len(r.Header.Values("Cookie")) != 0 || len(r.Trailer) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if !accepting() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if storage {
			if len(marker) != 0 || r.Method != http.MethodPost || r.URL.RawQuery != "" || len(r.Header.Values("Authorization")) != 0 ||
				len(r.Header.Values(metricsgrant.Header)) != 0 {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			sessions.ServeHTTP(w, r)
			return
		}
		route, ok := Match(hosts, r)
		if !ok || route.Backend != Iori || !route.Protected || r.Host != hosts.Primary ||
			r.Method != http.MethodGet || len(marker) != 1 || marker[0] != browserProfileValue ||
			len(r.URL.RawQuery) > maxPortalReadQueryBytes || !validBrowserAPIQuery(route, r.URL.RawQuery) ||
			!hasAuthorization(r.Header, "Bearer") || !emptyRequestBody(r, r.Header) ||
			(route.Name == applicationMetricsRoute && len(r.Header.Values(metricsgrant.Header)) != 1) ||
			(route.Name != applicationMetricsRoute && len(r.Header.Values(metricsgrant.Header)) != 0) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		forward := r.WithContext(access.WithBrowserRead(r.Context(), clientID))
		forward.Header = r.Header.Clone()
		forward.Header.Del(browserProfileHeader)
		public.ServeHTTP(w, forward)
	}), nil
}

// Require the exact browser SDK shape independently on the private hop.
// The service still checks the canonical resource and the user's permissions.
func validBrowserAPIQuery(route Route, raw string) bool {
	if bindPortalRead(&route, raw) != nil {
		return false
	}
	q, err := url.ParseQuery(raw)
	if err != nil || q.Encode() != raw {
		return false
	}
	for _, values := range q {
		if len(values) != 1 || values[0] == "" {
			return false
		}
	}
	switch route.Name {
	case "EnvironmentService_GetRevisionStatus":
		n, err := strconv.ParseInt(q.Get("revision"), 10, 64)
		return len(q) == 1 && err == nil && n > 0 && strconv.FormatInt(n, 10) == q.Get("revision")
	case "ApplicationService_List", "EnvironmentService_List", "EnvironmentService_ListSpecRevisions", "EnvironmentService_ListAuditEvents":
		if q.Get("pageSize") != strconv.Itoa(portalroute.CatalogPageSize) {
			return false
		}
		q.Del("pageSize")
		if q.Has("pageToken") {
			if !ioriclient.ValidPageToken(q.Get("pageToken")) {
				return false
			}
			q.Del("pageToken")
		}
		switch route.Name {
		case "ApplicationService_List":
			return len(q) == 1 && validBrowserParent("projects", q.Get("projectId"))
		case "EnvironmentService_List":
			return len(q) == 1 && validBrowserParent("applications", q.Get("applicationId"))
		}
		return len(q) == 0
	case applicationMetricsRoute:
		page := portalroute.Route{Metric: route.metrics.Metric}
		return route.metrics == page.MetricsQuery(time.Unix(route.metrics.End, 0))
	case "IngressLogs_Read", "ApplicationLogs_Read", "BuildLogs_Read", "DatabaseLogs_Read":
		return q.Get("limit") == strconv.Itoa(ioriclient.MaxLogEvents) && browserWindow(q, ioriclient.MaxLogWindow)
	case "DatabaseMetrics_Read":
		return browserWindow(q, portalroute.StatisticsWindow)
	default:
		return raw == ""
	}
}

func validBrowserParent(scope, id string) bool {
	page, ok := portalroute.Match(http.MethodGet, "/console/"+scope+"/"+id)
	return ok && page.Name == portalroute.View && page.ID == id
}

func browserWindow(q url.Values, duration time.Duration) bool {
	end, err := strconv.ParseInt(q.Get("end"), 10, 64)
	seconds := int64(duration / time.Second)
	return err == nil && end > seconds && strconv.FormatInt(end, 10) == q.Get("end") && strconv.FormatInt(end-seconds, 10) == q.Get("start")
}
