// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package portalroute

import (
	"net/http"
	"strings"
	"testing"
)

const (
	testEnvironment = "ien-00000000000000001"
	testBase        = "/console/environments/" + testEnvironment
)

func TestEnvironmentScopesBindExactView(t *testing.T) {
	for _, tc := range []struct {
		suffix, scope, order, metric string
		paginated                    bool
	}{
		{"", "environments", "", "", true},
		{"/events", "events", "", "", true},
		{"/resources", "resources", "", "", false},
		{"/logs/application", "application-logs", "", "", false},
		{"/logs/build", "build-logs", "", "", false},
		{"/logs/ingress", "ingress-logs", "", "", false},
		{"/metrics/request-rate", "metrics", "", "request-rate", false},
		{"/metrics/http-5xx-rate", "metrics", "", "http-5xx-rate", false},
		{"/databases", "database-status", "", "", false},
		{"/databases/notes-db/status", "database-status", "notes-db", "", false},
		{"/databases/notes-db/metrics", "database-metrics", "notes-db", "", false},
		{"/databases/catalog/logs", "database-logs", "catalog", "", false},
	} {
		path := testBase + tc.suffix
		for _, target := range []struct{ method, suffix, name string }{
			{"GET", "", View}, {"POST", "", SignIn}, {"GET", "/catalog", Catalog},
		} {
			r, ok := Match(target.method, path+target.suffix)
			want := Route{Name: target.name, ID: testEnvironment, Scope: tc.scope, Database: tc.order, Metric: tc.metric, Page: path}
			if !ok || r != want || r.AcceptsCursor() != (target.name == Catalog && tc.paginated) {
				t.Errorf("%s %s: got %+v, matched=%v", target.method, path+target.suffix, r, ok)
			}
		}
		for _, method := range []string{"POST", "PUT", "DELETE", "PATCH", "HEAD"} {
			if _, ok := Match(method, path+"/catalog"); ok {
				t.Errorf("accepted %s on data path %q", method, path)
			}
		}
	}
}

func TestEnvironmentSelectionIsClosed(t *testing.T) {
	for _, suffix := range []string{
		"/", "//events", "/events/", "/events?size=50", "/events/catalog/catalog", "/events/other",
		"/metrics", "/metrics/", "/metrics/all", "/metrics/request-rate/other", "/metrics/%72equest-rate",
		"/logs", "/logs/", "/logs/database", "/logs/application/ingress", "/logs/build/../application",
		"/databases/", "/databases/x", "/databases//logs", "/databases/-test/status",
		"/databases/db-/logs", "/databases/ABC/metrics", "/databases/db/shell",
		"/databases/db/metrics/series", "/databases/" + strings.Repeat("x", 64) + "/logs",
		"/databases/db%2Ftest/status", "/databases/../logs", "/resources/metrics", "/secrets",
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			if _, ok := Match(method, testBase+suffix); ok {
				t.Errorf("accepted %s %q", method, suffix)
			}
		}
	}
	for _, path := range []string{"/console/projects/p/events", "/console/applications/iap-00000000000000001/resources",
		"/console/projects/p/", "/console/projects/p/metrics/request-rate", "/console/environments/wrong/events"} {
		if _, ok := Match("GET", path); ok {
			t.Errorf("accepted %q", path)
		}
	}
}

func TestCatalogIsAValidProjectID(t *testing.T) {
	const page = "/console/projects/catalog"
	for _, tc := range []struct{ method, path, name string }{
		{http.MethodGet, page, View}, {http.MethodPost, page, SignIn},
		{http.MethodGet, page + "/catalog", Catalog},
	} {
		route, ok := Match(tc.method, tc.path)
		if !ok || route.Name != tc.name || route.ID != "catalog" || route.Page != page {
			t.Fatalf("%s %s returned %+v, matched=%t", tc.method, tc.path, route, ok)
		}
	}
}
