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
	"strconv"
	"strings"
	"testing"
	"time"

	metrics "github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/cliportal/portalroute"
	dbmetrics "github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	browserViewsEnvPage  = "/console/environments/" + routeTestEnvironment
	browserViewsEnvPath  = environments + "/" + routeTestEnvironment
	browserViewsOtherEnv = "ien-00000000000000009"
	browserViewsAddress  = `"address":{"accountId":"account","projectId":"project","applicationId":"` +
		routeTestApplication + `","environmentId":"` + routeTestEnvironment + `"}`
)

type browserViewsExchange struct {
	route string
	body  string
}

type browserViewsCall func(context.Context, *ioriclient.Client, cliportal.BrowserRead) error

func TestBrowserViewsSDKRoutes(t *testing.T) {
	asOf := time.Now().UTC().Truncate(time.Second)
	logs := ioriclient.LogQuery{
		Start: asOf.Add(-ioriclient.MaxLogWindow).Unix(), End: asOf.Unix(), Limit: ioriclient.MaxLogEvents,
	}
	logBody := fmt.Sprintf(`{"start":%d,"end":%d,"limit":%d,"events":[]}`, logs.Start, logs.End, logs.Limit)
	for _, tc := range []struct {
		name, path, route, body string
		paginated               bool
		call                    browserViewsCall
	}{
		{"applications", "/console/projects/project/catalog", "ApplicationService_List", `{"applications":[]}`, true,
			func(ctx context.Context, c *ioriclient.Client, read cliportal.BrowserRead) error {
				_, _, err := c.ListApplications(ctx, read.Page.ID, browserViewsCatalogPage(read.Cursor))
				return err
			}},
		{"environments", "/console/applications/" + routeTestApplication + "/catalog", "EnvironmentService_List", `{"environments":[]}`, true,
			func(ctx context.Context, c *ioriclient.Client, read cliportal.BrowserRead) error {
				_, _, err := c.ListEnvironments(ctx, read.Page.ID, browserViewsCatalogPage(read.Cursor))
				return err
			}},
		{"revision history", browserViewsEnvPage + "/catalog", "EnvironmentService_ListSpecRevisions", `{"specRevisions":[]}`, true,
			func(ctx context.Context, c *ioriclient.Client, read cliportal.BrowserRead) error {
				_, _, err := c.ListSpecRevisions(ctx, read.Page.ID, 25, read.Cursor)
				return err
			}},
		{"audit events", browserViewsEnvPage + "/events/catalog", "EnvironmentService_ListAuditEvents", `{"auditEvents":[]}`, true,
			func(ctx context.Context, c *ioriclient.Client, read cliportal.BrowserRead) error {
				_, _, err := c.ListAuditEvents(ctx, read.Page.ID, browserViewsCatalogPage(read.Cursor))
				return err
			}},
		{"revision status", "/environments/" + routeTestEnvironment + "/revisions/7/status", "EnvironmentService_GetRevisionStatus",
			`{` + browserViewsAddress + `,"revision":"7","desiredRevision":"7","evaluatedAt":"2026-12-20T06:00:00Z","state":"unassigned",
			"result":"wait","nextAction":"contact_platform_operator","pendingRouteRetirements":0,"diagnostics":[]}`, false,
			func(ctx context.Context, c *ioriclient.Client, read cliportal.BrowserRead) error {
				_, _, err := c.GetRevisionStatus(ctx, read.Page.ID, &read.Page.Revision)
				return err
			}},
		{"resources", browserViewsEnvPage + "/resources/catalog", workloadUsageRoute,
			`{` + browserViewsAddress + `,"revision":"0","evaluatedAt":"2026-12-20T06:00:00Z","components":[]}`, false,
			func(ctx context.Context, c *ioriclient.Client, read cliportal.BrowserRead) error {
				_, _, err := c.ReadWorkloadUsageWithIO(ctx, read.Page.ID)
				return err
			}},
		{"application logs", browserViewsEnvPage + "/logs/application/catalog", "ApplicationLogs_Read", logBody, false,
			func(ctx context.Context, c *ioriclient.Client, read cliportal.BrowserRead) error {
				_, _, err := c.ReadApplicationLogs(ctx, read.Page.ID, logs)
				return err
			}},
		{"ingress logs", browserViewsEnvPage + "/logs/ingress/catalog", "IngressLogs_Read", logBody, false,
			func(ctx context.Context, c *ioriclient.Client, read cliportal.BrowserRead) error {
				_, _, err := c.ReadIngressLogs(ctx, read.Page.ID, logs)
				return err
			}},
		{"build logs", browserViewsEnvPage + "/logs/build/catalog", "BuildLogs_Read", logBody, false,
			func(ctx context.Context, c *ioriclient.Client, read cliportal.BrowserRead) error {
				_, _, err := c.ReadBuildLogs(ctx, read.Page.ID, logs)
				return err
			}},
		{"database logs", browserViewsEnvPage + "/databases/primary/logs/catalog", "DatabaseLogs_Read", logBody, false,
			func(ctx context.Context, c *ioriclient.Client, read cliportal.BrowserRead) error {
				_, _, err := c.ReadDatabaseLogs(ctx, read.Page.ID, read.Page.Database, logs)
				return err
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := browserViewsRead(t, tc.path, asOf)
			if read.Page.AcceptsCursor() != tc.paginated {
				t.Fatal("unexpected pagination support")
			}
			exchange := browserViewsExchange{tc.route, tc.body}
			if err := runBrowserViewsSDK(t, read, tc.call, exchange); err != nil {
				t.Fatal(err)
			}
			if tc.paginated {
				t.Run("continuation", func(t *testing.T) {
					read.Cursor = "opaque-next-page_1.~"
					if err := runBrowserViewsSDK(t, read, tc.call, exchange); err != nil {
						t.Fatal(err)
					}
				})
			}
		})
	}
	for _, signal := range []string{metrics.RequestRate, metrics.HTTP5xxRate} {
		t.Run(signal, func(t *testing.T) {
			read := browserViewsRead(t, browserViewsEnvPage+"/metrics/"+signal+"/catalog", asOf)
			query := read.Page.MetricsQuery(asOf)
			body := browserViewsJSON(t, metrics.Series{Query: query, Samples: []metrics.Sample{}})
			call := func(ctx context.Context, c *ioriclient.Client, read cliportal.BrowserRead) error {
				_, _, err := c.ReadApplicationMetrics(ctx, read.Page.ID, query)
				return err
			}
			if err := runBrowserViewsSDK(t, read, call, browserViewsExchange{applicationMetricsRoute, body}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBrowserViewsDatabaseReads(t *testing.T) {
	asOf := time.Now().UTC().Truncate(time.Second)
	source := "db-" + strings.Repeat("a", 64)
	window := dbmetrics.PublicWindow{Start: asOf.Add(-portalroute.StatisticsWindow).Unix(), End: asOf.Unix()}
	dbSeries := dbmetrics.PublicResponse{
		EnvironmentID: routeTestEnvironment, RequestID: "primary", SourceID: source, Revision: 7, PublicWindow: window,
	}
	for _, metric := range dbmetrics.Metrics() {
		dbSeries.Series = append(dbSeries.Series, dbmetrics.Series{Metric: metric, Samples: []dbmetrics.Sample{}})
	}
	catalog := fmt.Sprintf(`{"environment":{"id":%q,"applicationId":%q,"accountId":"account","projectId":"project","registration":"confirmed"},
		"specState":"present","writePrecondition":"opaque-write-token",
		"current":{"revision":"7","normalizationVersion":1,"specDigest":"sha256:%s","createdAt":"2026-12-22T12:00:00Z",
		"spec":{"schemaVersion":"2","components":[{"componentId":"test-component"}],
		"databaseRequests":[{"id":"primary","class":"postgres-small"}]}},
		"databaseOrderTargets":[{"requestId":"primary","sourceId":%q}]}`,
		routeTestEnvironment, routeTestApplication, strings.Repeat("a", 64), source)
	readEnvironment := browserViewsExchange{"EnvironmentService_Get", catalog}
	for _, tc := range []struct {
		name, path string
		detail     browserViewsExchange
	}{
		{"catalog", "/databases/catalog", browserViewsExchange{}},
		{"status", "/databases/primary/status/catalog", browserViewsExchange{"DatabaseOrderStatus_Read",
			fmt.Sprintf(`{"environmentId":%q,"requestId":"primary","sourceId":%q,"class":"postgres-small","revision":"7",
			"phase":"Unknown","reason":"OwnerStatusNotConfigured","nextAction":"ContactOperator","evaluatedAt":"2026-12-22T12:00:00Z"}`,
				routeTestEnvironment, source)}},
		{"metrics", "/databases/primary/metrics/catalog", browserViewsExchange{"DatabaseMetrics_Read", browserViewsJSON(t, dbSeries)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := browserViewsRead(t, browserViewsEnvPage+tc.path, asOf)
			call := func(ctx context.Context, c *ioriclient.Client, read cliportal.BrowserRead) error {
				env, _, err := c.GetEnvironmentForDisplay(ctx, read.Page.ID)
				if err != nil {
					return err
				}
				if read.Page.Database == "" {
					_, err = ioriclient.DatabaseOrderCatalog(env)
					return err
				}
				order, err := ioriclient.SelectedDatabaseOrder(env, read.Page.ID, read.Page.Database)
				if err != nil {
					return err
				}
				if read.Page.Scope == "database-status" {
					_, _, err = c.GetDatabaseOrderStatus(ctx, read.Page.ID, order.RequestID, order.SourceID)
					return err
				}
				_, _, err = c.ReadDatabaseMetrics(ctx, read.Page.ID, order.RequestID, order.SourceID, window)
				return err
			}
			if tc.detail.route == "" {
				if err := runBrowserViewsSDK(t, read, call, readEnvironment); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err := runBrowserViewsSDK(t, read, call, readEnvironment, tc.detail); err != nil {
				t.Fatal(err)
			}
			t.Run("different response source", func(t *testing.T) {
				reply := tc.detail
				reply.body = strings.Replace(reply.body, source, "db-"+strings.Repeat("b", 64), 1)
				if err := runBrowserViewsSDK(t, read, call, readEnvironment, reply); err == nil {
					t.Fatal("SDK accepted a database response with a different catalog source")
				}
			})
		})
	}
}

func browserViewsRead(t *testing.T, path string, asOf time.Time) cliportal.BrowserRead {
	t.Helper()
	page, ok := portalroute.Match(http.MethodGet, path)
	if !ok {
		t.Fatalf("console route did not match %s", path)
	}
	return cliportal.BrowserRead{Page: page, AsOf: asOf}
}

func browserViewsCatalogPage(cursor string) ioriclient.CatalogPage {
	size := int32(25)
	page := ioriclient.CatalogPage{Size: &size}
	if cursor != "" {
		page.Token = &cursor
	}
	return page
}

func browserViewsJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func runBrowserViewsSDK(t *testing.T, read cliportal.BrowserRead, call browserViewsCall, exchanges ...browserViewsExchange) error {
	t.Helper()
	requests := 0
	transport := portalTestTransport(func(r *http.Request) (*http.Response, error) {
		if requests == len(exchanges) {
			t.Fatalf("unexpected SDK request %s", r.URL.RequestURI())
		}
		reply := exchanges[requests]
		requests++
		route, ok := Match(routeTestHosts, r)
		if !ok || route.Backend != Iori || !route.Protected || route.Name != reply.route {
			t.Fatalf("SDK request %s matched %+v, want protected Iori route %s", r.URL.RequestURI(), route, reply.route)
		}
		if err := bindPortalRead(&route, r.URL.RawQuery); err != nil {
			t.Fatalf("bindPortalRead rejected %s: %v", r.URL.RequestURI(), err)
		}
		if !validBrowserAPIQuery(route, r.URL.RawQuery) {
			t.Fatalf("browser API rejected %s", r.URL.RequestURI())
		}
		if !matchesBrowserView(read, route, r) {
			t.Fatalf("view %s rejected SDK request %s", read.Page.Page, r.URL.RequestURI())
		}
		checkBrowserViewsSubstitutions(t, read, route, r)
		return &http.Response{
			StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(reply.body)),
		}, nil
	})
	client, err := ioriclient.NewLocalReader("https://"+routeTestHosts.Primary, func(context.Context) (ioriclient.Credential, error) {
		return ioriclient.Credential{Bearer: "browser-view-test", SubjectID: "user:browser", ClientID: "browser"}, nil
	}, transport)
	if err != nil {
		t.Fatal(err)
	}
	err = call(t.Context(), client, read)
	if requests != len(exchanges) {
		t.Fatalf("SDK produced %d requests, want %d: %v", requests, len(exchanges), err)
	}
	return err
}

func checkBrowserViewsSubstitutions(t *testing.T, read cliportal.BrowserRead, route Route, original *http.Request) {
	t.Helper()
	reject := func(label string, bindErr error, mutate func(*http.Request)) {
		t.Helper()
		r := original.Clone(original.Context())
		mutate(r)
		changed, ok := Match(routeTestHosts, r)
		if !ok {
			t.Fatalf("%s: changed request has no public route: %s", label, r.URL.RequestURI())
		}
		if err := bindPortalRead(&changed, r.URL.RawQuery); !errors.Is(err, bindErr) {
			t.Errorf("%s: bindPortalRead(%s) returned %v, want %v", label, r.URL.RequestURI(), err, bindErr)
		} else if err == nil && matchesBrowserView(read, changed, r) {
			t.Errorf("%s: view accepted changed request %s", label, r.URL.RequestURI())
		}
	}
	rejectQuery := func(key, value string, bindErr error) {
		t.Helper()
		reject(key+"="+value, bindErr, func(r *http.Request) {
			q := r.URL.Query()
			if value == "" {
				q.Del(key)
			} else {
				q.Set(key, value)
			}
			r.URL.RawQuery = q.Encode()
		})
	}
	rejectPath := func(old, value string) {
		t.Helper()
		reject("path "+value, nil, func(r *http.Request) {
			r.URL.Path = strings.Replace(r.URL.Path, old, value, 1)
		})
	}
	if strings.HasPrefix(original.URL.Path, browserViewsEnvPath) {
		rejectPath(routeTestEnvironment, browserViewsOtherEnv)
	}
	if read.Page.AcceptsCursor() {
		rejectQuery("pageSize", "24", nil)
		rejectQuery("pageToken", "another-page-token", nil)
		if read.Cursor != "" {
			rejectQuery("pageToken", "", nil)
		}
	}
	query := original.URL.Query()
	if query.Has("start") {
		rejectQuery("start", strconv.FormatInt(read.AsOf.Unix()-899, 10), nil)
		rejectQuery("end", strconv.FormatInt(read.AsOf.Unix()-1, 10), nil)
	}
	if query.Has("limit") {
		rejectQuery("limit", "1", nil)
	}
	switch route.Name {
	case "ApplicationService_List":
		rejectQuery("projectId", "other-project", nil)
	case "EnvironmentService_List":
		rejectQuery("applicationId", "iap-00000000000000009", nil)
	case "EnvironmentService_ListAuditEvents":
		rejectQuery("tenant", "other-project", ErrInvalidRequest)
		if read.Cursor != "" {
			reject("duplicate cursor", ErrInvalidRequest, func(r *http.Request) {
				r.URL.RawQuery += "&pageToken=another-page-token"
			})
		}
	case "EnvironmentService_GetRevisionStatus":
		rejectQuery("revision", "8", nil)
	case "EnvironmentService_Get":
		rejectQuery("environmentId", browserViewsOtherEnv, ErrInvalidRequest)
		if read.Page.Database == "" {
			rejectPath(browserViewsEnvPath, browserViewsEnvPath+"/databaseRequests/primary/status")
		}
	case workloadUsageRoute:
		reject("missing I/O preference", nil, func(r *http.Request) { r.Header.Del("Prefer") })
		reject("different I/O preference", nil, func(r *http.Request) { r.Header.Set("Prefer", "return=minimal") })
	case applicationMetricsRoute:
		otherSignal := metrics.RequestRate
		if read.Page.Metric == otherSignal {
			otherSignal = metrics.HTTP5xxRate
		}
		rejectQuery("metric", otherSignal, nil)
		rejectQuery("metric", "unsupported-signal", ErrInvalidRequest)
		rejectQuery("step", "30", nil)
		reject("noncanonical query", nil, func(r *http.Request) {
			r.URL.RawQuery = strings.Replace(r.URL.RawQuery, "metric=", "%6Detric=", 1)
		})
	case "DatabaseLogs_Read":
		rejectQuery("database", "replica", nil)
		rejectQuery("database", "", ErrInvalidRequest)
	case "ApplicationLogs_Read":
		rejectPath("/applicationLogs", "/buildLogs")
	case "BuildLogs_Read":
		rejectPath("/buildLogs", "/applicationLogs")
	case "IngressLogs_Read":
		rejectPath("/ingressLogs", "/applicationLogs")
	case "DatabaseOrderStatus_Read", "DatabaseMetrics_Read":
		rejectPath("/databaseRequests/primary/", "/databaseRequests/replica/")
		rejectQuery("sourceId", "db-"+strings.Repeat("b", 64), ErrInvalidRequest)
	}
}
