// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/ingresslogs"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
)

type workloadLogAuthority struct {
	ingressAuthority
	action string
}

func (a *workloadLogAuthority) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	if relation == a.action {
		allowed, err := a.ingressAuthority.Check(ctx, actor, object, "v_readingresslogs")
		a.checks[len(a.checks)-1] = relation
		return allowed, err
	}
	return a.ingressAuthority.Check(ctx, actor, object, relation)
}

type workloadLogRepository struct{ metricsRepository }

func (r *workloadLogRepository) ReadEnvironment(ctx context.Context, address store.Address) (store.Environment, *store.Snapshot, error) {
	env, err := r.GetEnvironment(ctx, address.EnvironmentID)
	return env, &store.Snapshot{Revision: 1, NormalizationVersion: spec.Version4,
		Spec: []byte(`{"schemaVersion":"2","databaseRequests":[{"id":"primary","class":"postgres-small"}]}`)}, err
}

type workloadLogRead func(context.Context, store.Address, ingresslogs.WorkloadSource, string, ingresslogs.Query) ([]ingresslogs.WorkloadEvent, error)

func (read workloadLogRead) ReadWorkload(ctx context.Context, address store.Address, source ingresslogs.WorkloadSource,
	database string, query ingresslogs.Query,
) ([]ingresslogs.WorkloadEvent, error) {
	return read(ctx, address, source, database, query)
}

func (read workloadLogRead) ReadDatabase(ctx context.Context, address store.Address, database string, _ contract.Ownership,
	query ingresslogs.Query,
) ([]ingresslogs.WorkloadEvent, error) {
	return read(ctx, address, ingresslogs.DatabaseLogs, database, query)
}

func TestWorkloadLogRoutesSeparateRightsAndDatabaseOrders(t *testing.T) {
	tests := []struct {
		name, path, params, action, database string
		source                               ingresslogs.WorkloadSource
		allowed, revoke                      bool
		status, calls, checks                int
	}{
		{"build", "buildLogs", "", "v_readbuildlogs", "", ingresslogs.BuildLogs, true, false, 200, 1, 2},
		{"application", "applicationLogs", "", "v_readapplicationlogs", "", ingresslogs.ApplicationLogs, true, false, 200, 1, 2},
		{"database", "databaseLogs", "&database=primary", "v_readdatabaselogs", "primary", ingresslogs.DatabaseLogs, true, false, 200, 1, 2},
		{"database grant revoked during Victoria read", "databaseLogs", "&database=primary", "v_readdatabaselogs", "primary", ingresslogs.DatabaseLogs, true, true, 403, 1, 3},
		{"database name reused during Victoria read", "databaseLogs", "&database=primary", "v_readdatabaselogs", "primary", ingresslogs.DatabaseLogs, true, false, 503, 1, 2},
		{"unauthorized database", "databaseLogs", "&database=primary", "v_readdatabaselogs", "primary", ingresslogs.DatabaseLogs, false, false, 403, 0, 2},
		{"unknown database", "databaseLogs", "&database=other-db", "v_readdatabaselogs", "other-db", ingresslogs.DatabaseLogs, true, false, 404, 0, 2},
		{"database cannot use build", "buildLogs", "&database=primary", "v_readbuildlogs", "", ingresslogs.BuildLogs, true, false, 400, 0, 0},
		{"database cannot use ingress", "ingressLogs", "&database=primary", "v_readingresslogs", "", "", true, false, 400, 0, 0},
		{"duplicate database", "databaseLogs", "&database=primary&database=other-db", "v_readdatabaselogs", "", ingresslogs.DatabaseLogs, true, false, 400, 0, 0},
		{"revoked during read", "applicationLogs", "", "v_readapplicationlogs", "", ingresslogs.ApplicationLogs, true, true, 403, 1, 3},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			authority := &workloadLogAuthority{ingressAuthority{t: t, granted: test.allowed}, test.action}
			keys, err := service.NewPreconditionKeys("v1", map[string][]byte{"v1": make([]byte, 32)})
			if err != nil {
				t.Fatal(err)
			}
			registration := metricsRegistration(func(_ context.Context, addr store.Address) (bool, error) {
				return addr == metricsAddress, nil
			})
			repo := &databaseStatusTestRepository{
				workloadLogRepository: workloadLogRepository{metricsRepository{address: metricsAddress}}, generation: 3,
			}
			svc, err := service.New(repo, authority, registration, metricsManifest{}, keys,
				service.SpecRules{CurrentVersion: spec.Version4, Normalize: spec.NormalizeV1, DatabaseInstallationID: "installation-test"})
			if err != nil {
				t.Fatal(err)
			}
			since := time.Now().UTC().Add(-time.Hour)
			ownerCalls := 0
			svc, err = svc.WithDatabaseOrderStatus(func(ctx context.Context, basis service.DatabaseOrderStatusBasis) (service.DatabaseOrderStatusObservation, error) {
				ownerCalls++
				if !dborderstatus.CNPGLogsRequested(ctx) || dborderstatus.CNPGMetricsRequested(ctx) || basis.Address != metricsAddress ||
					basis.RequestID != "primary" || basis.AssignmentGeneration != 3 {
					t.Fatalf("invalid database log ownership request: %+v", basis)
				}
				at := time.Now().UTC()
				proof := contract.Ownership{ClusterID: "site-a", ClusterName: "iori-000000000000000000000000-pg",
					ClusterUID: "00000000-0000-4000-8000-000000000001", DatabaseUID: "00000000-0000-4000-8000-000000000002",
					PodUID: "00000000-0000-4000-8000-000000000003", PodName: "iori-000000000000000000000000-pg-1",
					Since: since, ObservedAt: at, FreshUntil: at.Add(time.Second)}
				if ownerCalls == 2 && test.name == "database name reused during Victoria read" {
					proof.ClusterUID = "00000000-0000-4000-8000-000000000004"
					proof.DatabaseUID = "00000000-0000-4000-8000-000000000005"
					proof.PodUID = "00000000-0000-4000-8000-000000000006"
				}
				return dborderstatus.Observation{
					Basis: basis, Reason: dborderstatus.PostgreSQLReady, SQLReachable: true,
					AdmissionDecisionID: "00000000-0000-4000-8000-000000000007", AdmissionSpecDigest: basis.SpecDigest,
					AdmissionRevision: 1, AdmissionAssignmentGeneration: 3, ObservedAt: at, FreshUntil: proof.FreshUntil, CNPGLogs: &proof,
				}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			var calls int
			svc, err = svc.WithWorkloadLogs(workloadLogRead(func(_ context.Context, address store.Address,
				source ingresslogs.WorkloadSource, database string, q ingresslogs.Query,
			) ([]ingresslogs.WorkloadEvent, error) {
				calls++
				if address != metricsAddress || source != test.source || database != test.database || q.Limit != 5 {
					t.Fatalf("unexpected private query: %+v %q %q %+v", address, source, database, q)
				}
				authority.revoked = test.revoke
				return []ingresslogs.WorkloadEvent{{Message: "confirmed-resource-log"}}, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			svc, err = svc.WithIngressLogs(ingressRead(func(context.Context, store.Address, ingresslogs.Query) ([]ingresslogs.Event, error) {
				t.Fatal("database query reached ingress reader")
				return nil, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			handler, err := New(svc, authority, false)
			if err != nil {
				t.Fatal(err)
			}
			end := time.Now().Unix()
			target := fmt.Sprintf("/iori/v1/environments/%s/%s?start=%d&end=%d&limit=5%s",
				metricsAddress.EnvironmentID, test.path, end-120, end, test.params)
			request := httptest.NewRequest(http.MethodGet, target, nil)
			request.Header.Set("Authorization", "Bearer unit-token")
			request.Header.Set("X-Iori-Account-Id", "foreign-header")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status || calls != test.calls || len(authority.checks) != test.checks ||
				(test.checks > 0 && authority.checks[0] != test.action) {
				t.Fatalf("status=%d calls=%d checks=%v body=%s", response.Code, calls, authority.checks, response.Body.String())
			}
			wantOwnerCalls := 0
			if test.source == ingresslogs.DatabaseLogs && test.calls > 0 {
				wantOwnerCalls = 2
			}
			if ownerCalls != wantOwnerCalls {
				t.Fatalf("owner checks = %d, want %d", ownerCalls, wantOwnerCalls)
			}
			if strings.Contains(response.Body.String(), "confirmed-resource-log") != (test.status == http.StatusOK) {
				t.Fatalf("unexpected log visibility: %s", response.Body.String())
			}
		})
	}
}
