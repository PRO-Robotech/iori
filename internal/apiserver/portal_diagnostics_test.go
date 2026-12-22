// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/pagetoken"

	"github.com/PRO-Robotech/iori/internal/appmetrics"
	dbmetrics "github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/ingresslogs"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	usage "github.com/PRO-Robotech/iori/internal/workloadusage/contract"
)

func TestEmbeddedPortalReadsDiagnosticsThroughPublicAPI(t *testing.T) {
	fixture := newPortalTestFixture(t)
	fixture.snapshot = &store.Snapshot{
		Revision: 7, NormalizationVersion: spec.Version4, Digest: "sha256:" + strings.Repeat("a", 64),
		CreatedAt: time.Now().Add(-time.Hour).UTC(),
		Spec:      []byte(`{"schemaVersion":"2","components":[{"componentId":"web","kind":"web"}],"databaseRequests":[{"id":"primary","class":"postgres-small"}]}`),
	}
	fixture.assignment = &store.AssignmentRecord{
		Generation: 3, ControllerSubjectID: "service_account:controller", ActivatedAt: &fixture.snapshot.CreatedAt,
		TargetsDigest: "sha256:" + strings.Repeat("b", 64),
	}
	svc, err := fixture.service(t, service.SpecRules{
		CurrentVersion: spec.Version4, Normalize: spec.NormalizeV1, DatabaseInstallationID: "portal-installation",
	}).WithRevisionStatusReads(fixture)
	if err != nil {
		t.Fatal(err)
	}
	readers := &portalDiagnosticReaders{t: t, address: fixture.address, since: fixture.snapshot.CreatedAt}
	cursors, err := service.NewCursorKeys("v1", map[string][]byte{"v1": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithAudit(readers, cursors)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithWorkloadLogs(readers)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithIngressLogs(portalIngressRead(readers.ingress))
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithApplicationMetrics(portalApplicationMetricsRead(readers.applicationMetrics))
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithDatabaseOrderStatus(readers.observeDatabase)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithDatabaseMetrics(readers)
	if err != nil {
		t.Fatal(err)
	}
	server := newEmbeddedPortalTestServer(t, fixture, svc)
	server.probes.accepting.Store(true)
	browser := &portalTestBrowser{handler: server.public.Handler}
	browser.signIn(t, "/console")
	const env = "/console/environments/" + portalTestEnv
	browser.request(t, http.MethodGet, env+"/logs/application/catalog", browser.view(t, env+"/logs/build"), http.StatusUnauthorized)
	if fixture.authentications != 0 {
		t.Fatal("unbound browser request reached Gateway admission")
	}
	for _, tc := range []struct {
		path, relation, backend, marker     string
		status, authentications, ownerReads int
		hidden, denied, revoke              bool
	}{
		{path: "/events", relation: "v_readaudit", backend: "audit", marker: `"action":"ReadSecretValue"`, status: 200, authentications: 2},
		{path: "/logs/application", relation: "v_readapplicationlogs", backend: string(ingresslogs.ApplicationLogs), marker: "iori_app log line", status: 200, authentications: 2},
		{path: "/logs/build", relation: "v_readbuildlogs", backend: string(ingresslogs.BuildLogs), marker: "iori_build log line", status: 200, authentications: 2},
		{path: "/logs/ingress", relation: "v_readingresslogs", backend: "ingress", marker: `"status":"201"`, status: 200, authentications: 2},
		{path: "/resources", relation: "v_readrevisionstatus", backend: "resources", marker: `"networkUsage":{"status":"source_not_configured"}`, status: 200, authentications: 2},
		{path: "/metrics/request-rate", relation: "v_readrevisionstatus", backend: appmetrics.RequestRate, marker: `"value":12.5`, status: 200, authentications: 2},
		{path: "/metrics/http-5xx-rate", relation: "v_readrevisionstatus", backend: appmetrics.HTTP5xxRate, marker: `"value":12.5`, status: 200, authentications: 2},
		{path: "/databases", marker: `"requestId":"primary","class":"postgres-small"`, status: 200, authentications: 2},
		{path: "/databases/primary/status", marker: `"reason":"PostgreSQLReady"`, status: 200, authentications: 4, ownerReads: 1},
		{path: "/databases/primary/logs", relation: "v_readdatabaselogs", backend: string(ingresslogs.DatabaseLogs), marker: "iori_database log line", status: 200, authentications: 2, ownerReads: 2},
		{path: "/databases/primary/metrics", relation: "v_readrevisionstatus", backend: "database-metrics", marker: `"value":4096`, status: 200, authentications: 4, ownerReads: 2},
		{path: "/logs/ingress", relation: "v_readingresslogs", status: 404, authentications: 1, hidden: true, denied: true},
		{path: "/logs/application", relation: "v_readapplicationlogs", status: 403, authentications: 2, denied: true},
		{path: "/logs/build", relation: "v_readbuildlogs", status: 403, authentications: 2, revoke: true},
		{path: "/metrics/request-rate", relation: "v_readrevisionstatus", status: 403, authentications: 1, denied: true},
		{path: "/databases/missing/status", status: 404, authentications: 2},
		{path: "/databases/primary/metrics", relation: "v_readrevisionstatus", status: 403, authentications: 4, denied: true},
	} {
		t.Run(tc.path, func(t *testing.T) {
			fixture.visible, fixture.permitted, fixture.revoke = !tc.hidden, !tc.denied, tc.revoke
			fixture.relation, fixture.traces = tc.relation, nil
			fixture.authentications, fixture.reads = 0, 0
			readers.reads, readers.ownerReads = nil, 0
			page := env + tc.path
			reply := browser.request(t, http.MethodGet, page+"/catalog", browser.view(t, page), tc.status)
			got := readers.reads
			if fixture.reads == 1 {
				got = append(got, "resources")
			}
			if fixture.reads > 1 || strings.Join(got, ",") != tc.backend || readers.ownerReads != tc.ownerReads ||
				fixture.authentications != tc.authentications {
				t.Fatalf("backend reads %v, revision reads %d, owner reads %d, authentications %d",
					got, fixture.reads, readers.ownerReads, fixture.authentications)
			}
			seen := make(map[string]bool)
			for _, trace := range fixture.traces {
				if seen[trace] {
					t.Fatal("reused an admission trace")
				}
				seen[trace] = true
			}
			body := reply.Body.String()
			if reply.Header().Get("Cache-Control") != "no-store" || strings.Contains(body, portalTestBearer) ||
				strings.Contains(body, "sourceId") || strings.Contains(body, portalDatabasePod) {
				t.Fatalf("unsafe diagnostics response: %s", body)
			}
			if tc.status == 200 && !strings.Contains(body, tc.marker) || tc.status != 200 && body != "" {
				t.Fatalf("unexpected diagnostics response: %s", body)
			}
			if tc.backend == "resources" && !strings.Contains(body, `"blockIoUsage":{"status":"source_not_configured"}`) {
				t.Fatalf("public API did not apply include=io to the browser read: %s", body)
			}
		})
	}

	fixture.permitted, fixture.revoke, fixture.relation = true, false, "v_readrevisionstatus"
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, portalTestOrigin+"/iori/v1/environments/"+portalTestEnv+"/resources", nil)
	request.Header.Set("Authorization", "Bearer "+portalTestBearer)
	reply := httptest.NewRecorder()
	server.public.Handler.ServeHTTP(reply, request)
	var plain usage.Snapshot
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &plain) != nil || len(plain.Components) != 1 ||
		plain.Components[0].Network != nil || plain.Components[0].BlockIO != nil {
		t.Fatalf("unexpected plain resource response: %d %s", reply.Code, reply.Body)
	}
}

func (f *portalTestFixture) ReadEnvironment(ctx context.Context, address store.Address) (store.Environment, *store.Snapshot, error) {
	env, err := f.GetEnvironment(ctx, address.EnvironmentID)
	return env, f.snapshot, err
}

func (f *portalTestFixture) ReadAssignment(_ context.Context, address store.Address) (store.AssignmentState, error) {
	if address != f.address {
		return store.AssignmentState{}, store.ErrNotFound
	}
	return store.AssignmentState{Address: address, Current: f.snapshot, Active: f.assignment, Latest: f.assignment}, nil
}

type portalDiagnosticReaders struct {
	t          *testing.T
	address    store.Address
	since      time.Time
	reads      []string
	ownerReads int
}

func (p *portalDiagnosticReaders) ListAuditEvents(_ context.Context, address store.Address, cursor *pagetoken.Cursor, limit int) ([]store.AuditEvent, error) {
	p.reads = append(p.reads, "audit")
	if address != p.address || cursor != nil || limit != 26 {
		p.t.Errorf("unexpected audit selection: %v %v %d", address, cursor, limit)
	}
	return []store.AuditEvent{{
		ID: "11111111-1111-4111-8111-111111111111", RequestID: "22222222-2222-4222-8222-222222222222",
		Address: address, EventAt: p.since.Truncate(time.Millisecond), RPC: store.VaultRPC("secret", "read"),
		SubjectID: "user:recipient", ClientID: "portal", Result: "read",
	}}, nil
}

func (p *portalDiagnosticReaders) checkLogQuery(address store.Address, query ingresslogs.Query) {
	p.t.Helper()
	if address != p.address || !query.Valid(time.Now()) || query.End-query.Start != int64(ioriclient.MaxLogWindow/time.Second) ||
		query.Limit != ioriclient.MaxLogEvents {
		p.t.Errorf("unexpected log selection: %v %+v", address, query)
	}
}

func (p *portalDiagnosticReaders) ReadWorkload(_ context.Context, address store.Address, source ingresslogs.WorkloadSource,
	database string, query ingresslogs.Query,
) ([]ingresslogs.WorkloadEvent, error) {
	p.reads = append(p.reads, string(source))
	p.checkLogQuery(address, query)
	if (source == ingresslogs.DatabaseLogs && database != "primary") || (source != ingresslogs.DatabaseLogs && database != "") {
		p.t.Errorf("unexpected database selection %q for %s", database, source)
	}
	return []ingresslogs.WorkloadEvent{{
		Timestamp: time.Unix(query.End-1, 0), PodName: "example-pod", Container: "web", Stream: "stdout", Message: string(source) + " log line",
	}}, nil
}

const portalDatabasePod = "iori-0123456789abcdef01234567-pg-1"

func (p *portalDiagnosticReaders) ReadDatabase(ctx context.Context, address store.Address, database string, owner dbmetrics.Ownership,
	query ingresslogs.Query,
) ([]ingresslogs.WorkloadEvent, error) {
	if owner.PodName != portalDatabasePod {
		p.t.Errorf("unexpected database log owner: %+v", owner)
	}
	return p.ReadWorkload(ctx, address, ingresslogs.DatabaseLogs, database, query)
}

func (p *portalDiagnosticReaders) ingress(_ context.Context, address store.Address, query ingresslogs.Query) ([]ingresslogs.Event, error) {
	p.reads = append(p.reads, "ingress")
	p.checkLogQuery(address, query)
	return []ingresslogs.Event{{Timestamp: time.Unix(query.End-1, 0), Method: "GET", Status: 201}}, nil
}

func (p *portalDiagnosticReaders) applicationMetrics(_ context.Context, address store.Address, query appmetrics.Query) ([]appmetrics.Sample, error) {
	p.reads = append(p.reads, query.Metric)
	if address != p.address || query.End-query.Start != 900 || query.Step != 60 {
		p.t.Errorf("unexpected application metrics selection: %v %+v", address, query)
	}
	return []appmetrics.Sample{{Timestamp: query.Start + query.Step, Value: 12.5}}, nil
}

func (p *portalDiagnosticReaders) observeDatabase(ctx context.Context, basis dborderstatus.Basis) (dborderstatus.Observation, error) {
	p.ownerReads++
	if basis.Address != p.address || basis.RequestID != "primary" || basis.Revision != 7 || basis.AssignmentGeneration != 3 {
		p.t.Errorf("unexpected database owner selection: %+v", basis)
	}
	now := time.Now().UTC()
	owner := dbmetrics.Ownership{
		ClusterID: "test-cluster", ClusterName: "iori-0123456789abcdef01234567-pg", PodName: portalDatabasePod,
		ClusterUID: "11111111-1111-4111-8111-111111111111", DatabaseUID: "22222222-2222-4222-8222-222222222222",
		PodUID: "33333333-3333-4333-8333-333333333333", Since: p.since, ObservedAt: now, FreshUntil: now.Add(5 * time.Second),
	}
	observation := dborderstatus.Observation{
		Basis: basis, Reason: dborderstatus.PostgreSQLReady, SQLReachable: true,
		AdmissionDecisionID: "44444444-4444-4444-8444-444444444444", AdmissionSpecDigest: basis.SpecDigest,
		AdmissionRevision: basis.Revision, AdmissionAssignmentGeneration: basis.AssignmentGeneration,
		ObservedAt: now, FreshUntil: owner.FreshUntil,
	}
	if dborderstatus.CNPGLogsRequested(ctx) {
		observation.CNPGLogs = &owner
	}
	if dborderstatus.CNPGMetricsRequested(ctx) {
		observation.CNPGMetrics = &owner
	}
	return observation, nil
}

func (p *portalDiagnosticReaders) Read(ctx context.Context, query dbmetrics.Query, owner func(context.Context) (dbmetrics.Ownership, error)) (dbmetrics.Result, error) {
	p.reads = append(p.reads, "database-metrics")
	for range 2 {
		if primary, err := owner(ctx); err != nil || primary.PodName != portalDatabasePod {
			p.t.Errorf("unexpected database metrics owner: %+v, %v", primary, err)
			return dbmetrics.Result{}, dbmetrics.ErrOwnership
		}
	}
	result := dbmetrics.Result{Query: query}
	for _, name := range dbmetrics.Metrics() {
		result.Series = append(result.Series, dbmetrics.Series{Metric: name, Samples: []dbmetrics.Sample{}})
	}
	result.Series[0].Samples = append(result.Series[0].Samples, dbmetrics.Sample{TimestampMillis: query.End, Value: 4096})
	return result, nil
}

type portalIngressRead func(context.Context, store.Address, ingresslogs.Query) ([]ingresslogs.Event, error)

func (f portalIngressRead) Read(ctx context.Context, address store.Address, query ingresslogs.Query) ([]ingresslogs.Event, error) {
	return f(ctx, address, query)
}

type portalApplicationMetricsRead func(context.Context, store.Address, appmetrics.Query) ([]appmetrics.Sample, error)

func (f portalApplicationMetricsRead) Read(ctx context.Context, address store.Address, query appmetrics.Query) ([]appmetrics.Sample, error) {
	return f(ctx, address, query)
}
