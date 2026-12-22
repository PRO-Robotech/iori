// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestApplicationMetricsHasIndependentOpenAPIBinding(t *testing.T) {
	document, err := os.ReadFile("../../docs/product/production/openapi-v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(document), "\n  /environments/{environment_id}/status:\n") {
		t.Fatal("existing revision status binding is missing from the released OpenAPI")
	}
	if !strings.Contains(string(document), "\n  /environments/{environment_id}/metrics:\n    get:\n") {
		t.Fatal("missing independent GET application metrics binding in the released OpenAPI")
	}
}

var metricsAddress = store.Address{
	AccountID: "acc-00000000000000001", ProjectID: "prj-00000000000000002",
	ApplicationID: "iap-00000000000000003", EnvironmentID: "ien-00000000000000004",
}

type metricsAuthorization struct {
	t             *testing.T
	audience      string
	account       string
	checks        []string
	initial       bool
	visible       bool
	beforeErr     error
	afterErr      error
	active        bool
	authenticated int
}

func (a *metricsAuthorization) Authenticate(_ context.Context, token string) (access.Actor, error) {
	a.authenticated++
	if token != "verified-metrics-bearer" {
		a.t.Fatalf("Kaname received the wrong test bearer: %q", token)
	}
	return access.Actor{SubjectID: "user:usr-00000000000000005", ClientID: "portal", Level: 2,
		DirectAudience: a.audience, AccountID: a.account, ExpiresAt: time.Now().Add(time.Hour)}, nil
}

func (a *metricsAuthorization) Check(_ context.Context, actor access.Actor, object, relation string) (bool, error) {
	a.t.Helper()
	if actor.SubjectID != "user:usr-00000000000000005" || actor.ClientID != "portal" ||
		object != "iori_environment:"+metricsAddress.EnvironmentID {
		a.t.Fatalf("unexpected Kaname subject or target: %+v %q", actor, object)
	}
	a.checks = append(a.checks, relation)
	if relation == "v_readenvironment" {
		return a.visible, nil
	}
	if relation != "v_readrevisionstatus" {
		a.t.Fatalf("unexpected Kaname relation: %q", relation)
	}
	if !a.active {
		return a.initial, a.beforeErr
	}
	return a.afterErr == nil, a.afterErr
}

type metricsRepository struct {
	service.Repository
	address store.Address
	reads   int
}

func (r *metricsRepository) GetEnvironment(_ context.Context, id string) (store.Environment, error) {
	r.reads++
	if id != metricsAddress.EnvironmentID {
		return store.Environment{}, store.ErrNotFound
	}
	return store.Environment{Address: r.address, Confirmed: true}, nil
}

type metricsRegistration func(context.Context, store.Address) (bool, error)

func (f metricsRegistration) Confirmed(ctx context.Context, address store.Address) (bool, error) {
	return f(ctx, address)
}

type metricsManifest struct{}

func (metricsManifest) CheckWithEvidence(context.Context, store.Environment, *ioriv1.ApplicationSpec) (string, time.Time, error) {
	return "", time.Time{}, errors.New("unexpected manifest lookup")
}

type metricsRead func(context.Context, store.Address, appmetrics.Query) ([]appmetrics.Sample, error)

func (f metricsRead) Read(ctx context.Context, address store.Address, query appmetrics.Query) ([]appmetrics.Sample, error) {
	return f(ctx, address, query)
}

func metricsTestEdge(t *testing.T, authority *metricsAuthorization, repo *metricsRepository, backend metricsRead) http.Handler {
	t.Helper()
	if backend == nil {
		return metricsReaderEdge(t, authority, repo, nil)
	}
	return metricsReaderEdge(t, authority, repo, backend)
}

func metricsReaderEdge(t *testing.T, authority *metricsAuthorization, repo *metricsRepository, backend service.ApplicationMetricsReader) http.Handler {
	t.Helper()
	keys, err := service.NewPreconditionKeys("v1", map[string][]byte{"v1": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	registration := metricsRegistration(func(_ context.Context, address store.Address) (bool, error) {
		return address.EnvironmentID == metricsAddress.EnvironmentID, nil
	})
	svc, err := service.New(repo, authority, registration, metricsManifest{}, keys,
		service.SpecRules{CurrentVersion: spec.Version3, Normalize: spec.NormalizeV1})
	if err != nil {
		t.Fatal(err)
	}
	if backend != nil {
		svc, err = svc.WithApplicationMetrics(backend)
		if err != nil {
			t.Fatal(err)
		}
	}
	server, err := New(svc, authority, false)
	if err != nil {
		t.Fatal(err)
	}
	return server
}

func metricsQuery() string {
	now := time.Now().Unix()
	return "metric=request-rate&start=" + strconv.FormatInt(now-300, 10) + "&end=" + strconv.FormatInt(now, 10) + "&step=30"
}

func metricsRequest(t *testing.T, handler http.Handler, query string, method string, bearer bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "/iori/v1/environments/"+metricsAddress.EnvironmentID+"/metrics?"+query, nil)
	if bearer {
		req.Header.Set("Authorization", "Bearer verified-metrics-bearer")
	}
	req.Header.Set("AccountID", "wrong-victoria-tenant")
	req.Header.Set("X-Scope-OrgID", "wrong-tenant")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	return response
}

func TestApplicationMetricsUsesCanonicalScopeAndRechecksPrincipal(t *testing.T) {
	for _, test := range []struct {
		name        string
		initial     bool
		visible     bool
		before, end error
		moveScope   bool
		status      int
		cause       string
		reads       int
	}{
		{"allowed", true, false, nil, nil, false, 200, "", 1},
		{"hidden", false, false, nil, nil, false, 404, "target not found", 0},
		{"visible without status access", false, true, nil, nil, false, 403, "action is not permitted", 0},
		{"initial authority unavailable", false, false, access.ErrUnavailable, nil, false, 503, "required dependency is unavailable", 0},
		{"revoked credential", true, false, nil, access.ErrUnauthenticated, false, 401, "authentication failed", 1},
		{"lost second check", true, false, nil, access.ErrUnavailable, false, 503, "required dependency is unavailable", 1},
		{"scope changed during query", true, false, nil, nil, true, 404, "target not found", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			auth := &metricsAuthorization{t: t, initial: test.initial, visible: test.visible, beforeErr: test.before, afterErr: test.end}
			repo := &metricsRepository{address: metricsAddress}
			var called int
			edge := metricsTestEdge(t, auth, repo, func(_ context.Context, address store.Address, query appmetrics.Query) ([]appmetrics.Sample, error) {
				called++
				if address != metricsAddress || query.Metric != "request-rate" || query.Step != 30 {
					t.Fatalf("backend received noncanonical input: %+v %+v", address, query)
				}
				auth.active = true
				if test.moveScope {
					repo.address.ProjectID = "prj-00000000000000009"
				}
				return []appmetrics.Sample{{Timestamp: query.Start, Value: 123.25}}, nil
			})
			got := metricsRequest(t, edge, metricsQuery(), http.MethodGet, true)
			if got.Code != test.status || called != test.reads {
				t.Fatalf("status %d, backend calls %d: %s", got.Code, called, got.Body.String())
			}
			if got.Header().Get("Cache-Control") != "no-store" || got.Header().Get("X-Request-Id") == "" {
				t.Fatal("missing common public admission response headers")
			}
			if test.status != 200 {
				if strings.Contains(got.Body.String(), "123.25") || !strings.Contains(got.Body.String(), test.cause) {
					t.Fatalf("unexpected refusal body: %s", got.Body.String())
				}
				return
			}
			var series appmetrics.Series
			if err := json.Unmarshal(got.Body.Bytes(), &series); err != nil || series.Metric != "request-rate" ||
				len(series.Samples) != 1 || series.Samples[0].Value != 123.25 {
				t.Fatalf("unexpected projected metrics: %+v, %v", series, err)
			}
			if strings.Join(auth.checks, ",") != "v_readrevisionstatus,v_readrevisionstatus" || repo.reads != 2 {
				t.Fatalf("the exact permission and stored address were not checked twice: %v, %d", auth.checks, repo.reads)
			}
		})
	}
}

func TestApplicationMetricsRejectsClientSelectorsAndUnboundedQueries(t *testing.T) {
	for _, test := range []struct {
		name, query, method string
		bearer              bool
		status              int
	}{
		{"client query", metricsQuery() + "&query=up", http.MethodGet, true, 400},
		{"client tenant", metricsQuery() + "&tenant=other", http.MethodGet, true, 400},
		{"dimension override", metricsQuery() + "&project_id=other", http.MethodGet, true, 400},
		{"duplicate key", metricsQuery() + "&st%65p=60", http.MethodGet, true, 400},
		{"too small step", strings.Replace(metricsQuery(), "step=30", "step=1", 1), http.MethodGet, true, 400},
		{"leading zero", strings.Replace(metricsQuery(), "step=30", "step=030", 1), http.MethodGet, true, 400},
		{"unknown metric", strings.Replace(metricsQuery(), "request-rate", "up", 1), http.MethodGet, true, 400},
		{"write", metricsQuery(), http.MethodPost, true, 404},
		{"no request credential", metricsQuery(), http.MethodGet, false, 401},
	} {
		t.Run(test.name, func(t *testing.T) {
			authority := &metricsAuthorization{t: t, initial: true}
			edge := metricsTestEdge(t, authority, &metricsRepository{address: metricsAddress},
				func(context.Context, store.Address, appmetrics.Query) ([]appmetrics.Sample, error) {
					t.Fatal("unadmitted request reached VictoriaMetrics")
					return nil, nil
				})
			response := metricsRequest(t, edge, test.query, test.method, test.bearer)
			if response.Code != test.status || len(authority.checks) != 0 {
				t.Fatalf("status %d, IAM checks %v: %s", response.Code, authority.checks, response.Body.String())
			}
		})
	}
}

func TestApplicationMetricsUnconfiguredAndBackendFailure(t *testing.T) {
	authority := &metricsAuthorization{t: t, initial: true}
	repo := &metricsRepository{address: metricsAddress}
	disabled := metricsTestEdge(t, authority, repo, nil)
	if response := metricsRequest(t, disabled, metricsQuery(), http.MethodGet, true); response.Code != 404 || authority.authenticated != 0 {
		t.Fatalf("disabled route unexpectedly admitted a request: %d, %d", response.Code, authority.authenticated)
	}
	enabled := metricsTestEdge(t, authority, repo, func(context.Context, store.Address, appmetrics.Query) ([]appmetrics.Sample, error) {
		authority.active = true
		return nil, errors.New("private-backend-marker")
	})
	response := metricsRequest(t, enabled, metricsQuery(), http.MethodGet, true)
	if response.Code != 503 || !strings.Contains(response.Body.String(), "required dependency is unavailable") ||
		strings.Contains(response.Body.String(), "private-backend-marker") {
		t.Fatalf("backend failure escaped the public error contract: %d %s", response.Code, response.Body.String())
	}
}
