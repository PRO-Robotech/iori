// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	metrics "github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	dbmetrics "github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	workloadusage "github.com/PRO-Robotech/iori/internal/workloadusage/contract"
)

func TestPortalReadDispatcherSDKRoutes(t *testing.T) {
	const origin = "https://portal.invalid"
	const bearer = "portal-recipient"
	const envObject = "iori_environment:" + routeTestEnvironment
	env := environments + "/" + routeTestEnvironment
	end := time.Now().Unix() - 60
	start := end - 300
	query := metrics.Query{Metric: metrics.RequestRate, Start: start, End: end, Step: 30}
	logWindow := ioriclient.LogQuery{Start: start, End: end, Limit: 5}
	logQuery := fmt.Sprintf("end=%d&limit=5&start=%d", end, start)
	logBody := fmt.Sprintf(`{"start":%d,"end":%d,"limit":5,"events":[]}`, start, end)
	source := "db-" + strings.Repeat("a", 64)
	dbWindow := dbmetrics.PublicWindow{Start: start, End: end}
	dbSeries := dbmetrics.PublicResponse{EnvironmentID: routeTestEnvironment, RequestID: "primary", SourceID: source,
		Revision: 7, PublicWindow: dbWindow}
	for _, metric := range dbmetrics.Metrics() {
		dbSeries.Series = append(dbSeries.Series, dbmetrics.Series{Metric: metric, Samples: []dbmetrics.Sample{}})
	}
	dbBody, err := json.Marshal(dbSeries)
	if err != nil {
		t.Fatal(err)
	}
	auditSize, auditCursor := int32(5), "opaque-audit-cursor"
	credential := func(context.Context) (ioriclient.Credential, error) {
		return ioriclient.Credential{Bearer: bearer, SubjectID: "user:actor", ClientID: "cli"}, nil
	}
	for _, tc := range []struct {
		name, target, object, permission, body string
		call                                   func(context.Context, *ioriclient.Client) error
	}{
		{"applications", applications + "?projectId=project", "project:project", "viewer", `{"applications":[]}`,
			func(ctx context.Context, c *ioriclient.Client) error {
				_, _, err := c.ListApplications(ctx, "project", ioriclient.CatalogPage{})
				return err
			}},
		{"environments", environments + "?applicationId=" + routeTestApplication, "iori_application:" + routeTestApplication,
			"v_listenvironments", `{"environments":[]}`, func(ctx context.Context, c *ioriclient.Client) error {
				_, _, err := c.ListEnvironments(ctx, routeTestApplication, ioriclient.CatalogPage{})
				return err
			}},
		{"history", env + "/specRevisions?pageSize=5", "iori_environment:" + routeTestEnvironment,
			"v_readspechistory", `{"specRevisions":[]}`, func(ctx context.Context, c *ioriclient.Client) error {
				_, _, err := c.ListSpecRevisions(ctx, routeTestEnvironment, 5, "")
				return err
			}},
		{"status", env + "/status?revision=7", "iori_environment:" + routeTestEnvironment, "v_readrevisionstatus",
			fmt.Sprintf(`{"address":{"accountId":"account","projectId":"project","applicationId":%q,"environmentId":%q},
			"revision":"7","desiredRevision":"7","evaluatedAt":"2026-12-20T06:00:00Z","state":"unassigned",
			"result":"wait","nextAction":"contact_platform_operator","pendingRouteRetirements":0,"diagnostics":[]}`,
				routeTestApplication, routeTestEnvironment), func(ctx context.Context, c *ioriclient.Client) error {
				revision := int64(7)
				_, _, err := c.GetRevisionStatus(ctx, routeTestEnvironment, &revision)
				return err
			}},
		{"environment", env, "", "",
			fmt.Sprintf(`{"environment":{"id":%q,"applicationId":%q,"accountId":"account","projectId":"project","registration":"confirmed"},
			"specState":"absent","writePrecondition":"opaque-write-token"}`, routeTestEnvironment, routeTestApplication),
			func(ctx context.Context, c *ioriclient.Client) error {
				_, _, err := c.GetEnvironment(ctx, routeTestEnvironment)
				return err
			}},
		{"audit events", env + "/auditEvents?pageSize=5&pageToken=" + auditCursor, envObject, "v_readaudit", `{"auditEvents":[]}`,
			func(ctx context.Context, c *ioriclient.Client) error {
				_, _, err := c.ListAuditEvents(ctx, routeTestEnvironment, ioriclient.CatalogPage{Size: &auditSize, Token: &auditCursor})
				return err
			}},
		{"application metrics", env + fmt.Sprintf("/metrics?end=%d&metric=request-rate&start=%d&step=30", end, start), envObject,
			"v_readrevisionstatus", fmt.Sprintf(`{"metric":"request-rate","start":%d,"end":%d,"step":30,"samples":[]}`, start, end),
			func(ctx context.Context, c *ioriclient.Client) error {
				_, _, err := c.ReadApplicationMetrics(ctx, routeTestEnvironment, query)
				return err
			}},
		{"resources", env + "/resources", envObject, "v_readrevisionstatus",
			fmt.Sprintf(`{"address":{"accountId":"account","projectId":"project","applicationId":%q,"environmentId":%q},
			"revision":"0","evaluatedAt":"2026-12-20T06:00:00Z","components":[]}`, routeTestApplication, routeTestEnvironment),
			func(ctx context.Context, c *ioriclient.Client) error {
				_, _, err := c.ReadWorkloadUsageWithIO(ctx, routeTestEnvironment)
				return err
			}},
		{"ingress logs", env + "/ingressLogs?" + logQuery, envObject, "v_readingresslogs", logBody,
			func(ctx context.Context, c *ioriclient.Client) error {
				_, _, err := c.ReadIngressLogs(ctx, routeTestEnvironment, logWindow)
				return err
			}},
		{"application logs", env + "/applicationLogs?" + logQuery, envObject, "v_readapplicationlogs", logBody,
			func(ctx context.Context, c *ioriclient.Client) error {
				_, _, err := c.ReadApplicationLogs(ctx, routeTestEnvironment, logWindow)
				return err
			}},
		{"build logs", env + "/buildLogs?" + logQuery, envObject, "v_readbuildlogs", logBody,
			func(ctx context.Context, c *ioriclient.Client) error {
				_, _, err := c.ReadBuildLogs(ctx, routeTestEnvironment, logWindow)
				return err
			}},
		{"database logs", env + "/databaseLogs?database=primary&" + logQuery, envObject, "v_readdatabaselogs", logBody,
			func(ctx context.Context, c *ioriclient.Client) error {
				_, _, err := c.ReadDatabaseLogs(ctx, routeTestEnvironment, "primary", logWindow)
				return err
			}},
		{"database status", env + "/databaseRequests/primary/status", envObject, "v_readenvironment",
			fmt.Sprintf(`{"environmentId":%q,"requestId":"primary","sourceId":%q,"class":"postgres-small","revision":"7",
			"phase":"Unknown","reason":"OwnerStatusNotConfigured","nextAction":"ContactOperator","evaluatedAt":"2026-12-20T06:00:00Z"}`,
				routeTestEnvironment, source), func(ctx context.Context, c *ioriclient.Client) error {
				_, _, err := c.GetDatabaseOrderStatus(ctx, routeTestEnvironment, "primary", source)
				return err
			}},
		{"database metrics", env + fmt.Sprintf("/databaseRequests/primary/metrics?end=%d&start=%d", end, start), envObject,
			"v_readrevisionstatus", string(dbBody), func(ctx context.Context, c *ioriclient.Client) error {
				_, _, err := c.ReadDatabaseMetrics(ctx, routeTestEnvironment, "primary", source, dbWindow)
				return err
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authority := policyUser()
			authority.allow, authority.allowObject = tc.permission, tc.object
			calls := 0
			wantHeader := http.Header{"Accept": {"application/json"}, "Authorization": {"Bearer " + bearer}}
			if tc.name == "resources" {
				wantHeader.Set("Prefer", workloadusage.IOPreference)
			}
			dispatcher, err := NewPortalReadDispatcher(origin, authority, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Method != http.MethodGet || r.URL.RequestURI() != tc.target || r.URL.Host != "" ||
					r.Host != "portal.invalid" || r.TLS != nil || !reflect.DeepEqual(r.Header, wantHeader) {
					t.Errorf("unexpected request delivered to the public handler for %s", tc.name)
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Set-Cookie", "server=unexpected")
				w.Header().Set(metricsgrant.Header, "unexpected-secret")
				_, _ = io.WriteString(w, tc.body)
			}))
			if err != nil {
				t.Fatal(err)
			}
			client, err := ioriclient.NewLocalReader(origin, credential, portalTestTransport(func(r *http.Request) (*http.Response, error) {
				for _, header := range []string{"AccountID", "ProjectID", "Origin", "Cookie", "X-Forwarded-For", "X-Forwarded-User",
					revisionViewHeader, wirejson.RegistrationAuthorizationHeader, wirejson.VaultAuthorizationHeader, metricsgrant.Header} {
					r.Header.Set(header, "spoofed")
				}
				if tc.name != "resources" {
					r.Header.Set("Prefer", workloadusage.IOPreference)
				}
				resp, err := dispatcher.RoundTrip(r)
				if err == nil && len(resp.Header) != 1 {
					t.Errorf("unexpected response headers: %v", resp.Header)
				}
				return resp, err
			}))
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.call(t.Context(), client); err != nil {
				t.Fatal(err)
			}
			var wantChecks []string
			if tc.permission != "" {
				wantChecks = []string{tc.object + "#" + tc.permission}
			}
			if calls != 1 || authority.token != bearer || !slices.Equal(authority.queries, wantChecks) {
				t.Fatalf("unexpected calls, token or Gateway permission checks: %d, %v", calls, authority.queries)
			}
		})
	}
}

func TestPortalReadDispatcherRejectsRequestsOutsideSDKRoutes(t *testing.T) {
	const origin = "https://portal.invalid"
	env := environments + "/" + routeTestEnvironment
	end := time.Now().Unix() - 60
	metric := metricsQueryString(metrics.Query{Metric: metrics.RequestRate, Start: end - 300, End: end, Step: 30})
	authority := policyUser()
	dispatcher, err := NewPortalReadDispatcher(origin, authority, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("disallowed request reached the API")
	}))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, method, target string
		body                 io.Reader
		mutate               func(*http.Request)
	}{
		{name: "method", method: http.MethodPost, target: origin + applications},
		{name: "other GET", target: origin + environments + "/" + routeTestEnvironment + "/specRevisions/7"},
		{name: "login", target: origin + "/cli/v1/oauth/callback"},
		{name: "non-TLS", target: "http://portal.invalid" + applications},
		{name: "other origin", target: "https://other.invalid" + applications},
		{name: "other port", target: "https://portal.invalid:444" + applications},
		{name: "host override", target: origin + applications, mutate: func(r *http.Request) { r.Host = "other.invalid" }},
		{name: "escaped path", target: origin + "/iori/v1/%61pplications"},
		{name: "fragment", target: origin + applications + "#fragment"},
		{name: "malformed query", target: origin + applications + "?projectId=%ZZ"},
		{name: "trailing question mark", target: origin + applications + "?"},
		{name: "body", target: origin + applications, body: strings.NewReader("unexpected")},
		{name: "browser facade", target: origin + "/console/environments/" + routeTestEnvironment + "/events/catalog"},
		{name: "diagnostic write", method: http.MethodPost, target: origin + env + "/auditEvents"},
		{name: "encoded diagnostic path", target: origin + env + "/databaseRequests/pri%6dary/status"},
		{name: "nested diagnostic path", target: origin + env + "/databaseRequests/primary/status/other"},
		{name: "foreign diagnostic origin", target: "https://other.invalid" + env + "/resources"},
		{name: "audit extra selector", target: origin + env + "/auditEvents?tenant=other"},
		{name: "audit duplicate cursor", target: origin + env + "/auditEvents?pageToken=token&page%54oken=other"},
		{name: "application metrics selector", target: origin + env + "/metrics?" + metric + "&query=up"},
		{name: "application metrics missing window", target: origin + env + "/metrics?metric=request-rate"},
		{name: "log routing", target: origin + env + "/ingressLogs?start=1&end=2&limit=5&tenant=other"},
		{name: "database logs missing order", target: origin + env + "/databaseLogs?start=1&end=2&limit=5"},
		{name: "database metrics selector", target: origin + env + "/databaseRequests/primary/metrics?start=1&end=2&tenant=other"},
		{name: "database status source override", target: origin + env + "/databaseRequests/primary/status?sourceId=other"},
		{name: "environment parent override", target: origin + env + "?accountId=other"},
		{name: "resources parent override", target: origin + env + "/resources?environmentId=other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := http.NewRequestWithContext(t.Context(), tc.method, tc.target, tc.body)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Authorization", "Bearer portal-recipient")
			if tc.mutate != nil {
				tc.mutate(r)
			}
			if resp, err := dispatcher.RoundTrip(r); resp != nil || (err != ErrInvalidRequest && err != ErrNotFound) {
				t.Fatalf("RoundTrip returned status or unexpected error: %v", err)
			}
		})
	}
	if authority.token != "" {
		t.Error("disallowed request was authenticated")
	}
}

func TestPortalReadDispatcherDeniesOtherEnvironmentsAndMetricsVisibility(t *testing.T) {
	const origin = "https://portal.invalid"
	const otherEnvironment = "ien-00000000000000009"
	const otherObject = "iori_environment:" + otherEnvironment
	end := time.Now().Unix() - 60
	metric := metricsQueryString(metrics.Query{Metric: metrics.RequestRate, Start: end - 300, End: end, Step: 30})
	for _, tc := range []struct {
		name, path, permission, allowObject string
		wantCode                            int
		wantChecks                          []string
	}{
		{"neighbor audit", "/auditEvents", "v_readaudit", "iori_environment:" + routeTestEnvironment,
			http.StatusNotFound, []string{otherObject + "#v_readaudit", otherObject + "#v_readenvironment"}},
		{"neighbor database status", "/databaseRequests/primary/status", "v_readenvironment", "iori_environment:" + routeTestEnvironment,
			http.StatusNotFound, []string{otherObject + "#v_readenvironment"}},
		{"metrics visibility", "/metrics?" + metric, "v_readenvironment", otherObject,
			http.StatusForbidden, []string{otherObject + "#v_readrevisionstatus", otherObject + "#v_readenvironment"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authority := policyUser()
			authority.allow, authority.allowObject = tc.permission, tc.allowObject
			dispatcher, err := NewPortalReadDispatcher(origin, authority, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("denied request reached the public API")
			}))
			if err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin+environments+"/"+otherEnvironment+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer portal-recipient")
			req.Header.Set(metricsgrant.Header, "spoofed")
			resp, err := dispatcher.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.wantCode || !slices.Equal(authority.queries, tc.wantChecks) {
				t.Fatalf("HTTP %d, permission checks %v", resp.StatusCode, authority.queries)
			}
		})
	}
}

func TestPortalReadDispatcherBoundsResponseAndObservesCancellation(t *testing.T) {
	const origin = "https://portal.invalid"
	for _, tc := range []struct {
		name string
		want error
	}{
		{"response limit", ErrUnavailable},
		{"cancellation", context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			authority := policyUser()
			authority.allow = "viewer"
			dispatcher, err := NewPortalReadDispatcher(origin, authority, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, ok := r.Context().Deadline(); !ok {
					t.Error("lost the request deadline")
				}
				for _, header := range []string{"Cookie", "X-Forwarded-User", "X-Iori-Revision-View", "Origin"} {
					if r.Header.Get(header) != "" {
						t.Errorf("forwarded caller-controlled header %s", header)
					}
				}
				if tc.want == context.Canceled {
					cancel()
					if r.Context().Err() != context.Canceled {
						t.Error("API handler did not receive cancellation")
					}
					w.WriteHeader(http.StatusOK)
					return
				}
				if n, err := w.Write(make([]byte, ioriclient.MaxResponseBytes)); n != ioriclient.MaxResponseBytes || err != nil {
					t.Fatalf("valid-length write: %d, %v", n, err)
				}
				if _, err := w.Write([]byte{0}); !errors.Is(err, ErrUnavailable) {
					t.Fatalf("expected response overflow, got %v", err)
				}
			}))
			if err != nil {
				t.Fatal(err)
			}
			ctx, timeout := context.WithTimeout(ctx, time.Second)
			defer timeout()
			r, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+applications+"?projectId=project", nil)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Authorization", "Bearer portal-recipient")
			r.Header.Set("Cookie", "portal=bogus")
			r.Header.Set("X-Forwarded-User", "other")
			r.Header.Set("X-Iori-Revision-View", "bogus")
			r.Header.Set("Origin", "https://other.invalid")
			if resp, err := dispatcher.RoundTrip(r); resp != nil || !errors.Is(err, tc.want) {
				t.Fatalf("RoundTrip error = %v, want %v", err, tc.want)
			}
		})
	}
}
