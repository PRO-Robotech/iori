// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
)

type databaseStatusTestRepository struct {
	workloadLogRepository
	generation int64
}

func (r *databaseStatusTestRepository) ReadEnvironment(ctx context.Context, addr store.Address) (store.Environment, *store.Snapshot, error) {
	env, snapshot, err := r.workloadLogRepository.ReadEnvironment(ctx, addr)
	snapshot.Digest = "sha256:" + strings.Repeat("a", 64)
	return env, snapshot, err
}

func (r *databaseStatusTestRepository) ReadAssignment(ctx context.Context, addr store.Address) (store.AssignmentState, error) {
	_, snapshot, err := r.ReadEnvironment(ctx, addr)
	var active *store.AssignmentRecord
	if r.generation != 0 {
		now := time.Now()
		active = &store.AssignmentRecord{
			Generation: r.generation, ControllerSubjectID: "service_account:sva00000000000000006",
			ActivatedAt: &now, TargetsDigest: "sha256:" + strings.Repeat("b", 64),
		}
	}
	return store.AssignmentState{Address: addr, Latest: active, Active: active, Current: snapshot}, err
}

type databaseStatusTestAuthority struct {
	ingressAuthority
	allow bool
}

func (a *databaseStatusTestAuthority) Check(_ context.Context, actor access.Actor, object, relation string) (bool, error) {
	a.t.Helper()
	if actor.SubjectID != "user:usr-00000000000000005" ||
		object != "iori_environment:"+metricsAddress.EnvironmentID || relation != "v_readenvironment" {
		a.t.Fatalf("unexpected database status authorization %s %s %s", actor.SubjectID, object, relation)
	}
	a.checks = append(a.checks, relation)
	return a.allow, nil
}

func TestDatabaseOrderStatusHTTPUsesScopedFreshOwnerFacts(t *testing.T) {
	for _, tc := range []struct {
		name, requestID     string
		ownerReason, reason string
		status, calls       int
	}{
		{"owner not configured", "primary", "", dborderstatus.OwnerStatusNotConfigured, 200, 0},
		{"no active assignment", "primary", "unassigned", dborderstatus.AssignmentUnavailable, 200, 0},
		{"ready on verified SQL", "primary", dborderstatus.PostgreSQLReady, dborderstatus.PostgreSQLReady, 200, 1},
		{"in progress", "primary", dborderstatus.WaitingForResources, dborderstatus.WaitingForResources, 200, 1},
		{"terminal failure", "primary", dborderstatus.ProvisioningFailed, dborderstatus.ProvisioningFailed, 200, 1},
		{"publication is insufficient", "primary", "without-sql", dborderstatus.OwnerEvidenceInvalid, 200, 1},
		{"owner timed out", "primary", "owner-error", dborderstatus.OwnerStatusUnavailable, 200, 1},
		{"expired observation", "primary", "expired", dborderstatus.OwnerObservationStale, 200, 1},
		{"foreign observation", "primary", "wrong-scope", dborderstatus.OwnerEvidenceInvalid, 200, 1},
		{"stale admission digest", "primary", "wrong-digest", dborderstatus.OwnerEvidenceInvalid, 200, 1},
		{"missing order", "private-order", dborderstatus.PostgreSQLReady, "", 404, 0},
		{"unexpected query", "primary?account=other", dborderstatus.PostgreSQLReady, "", 400, 0},
		{"no initial access", "primary", "denied", "", 404, 0},
		{"revoke current access", "primary", "revoked", "", 404, 1},
		{"change current assignment", "primary", "changed", "", 503, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const installer = "installation-test"
			const privateDecision = "40a03bdc-b55f-4944-97dd-dc8a43aecae8"
			auth := &databaseStatusTestAuthority{ingressAuthority: ingressAuthority{t: t}, allow: tc.ownerReason != "denied"}
			repo := &databaseStatusTestRepository{
				workloadLogRepository: workloadLogRepository{metricsRepository{address: metricsAddress}},
				generation:            3,
			}
			if tc.ownerReason == "unassigned" {
				repo.generation = 0
			}
			keys, err := service.NewPreconditionKeys("v1", map[string][]byte{"v1": make([]byte, 32)})
			if err != nil {
				t.Fatal(err)
			}
			registration := metricsRegistration(func(_ context.Context, addr store.Address) (bool, error) {
				return addr == metricsAddress, nil
			})
			svc, err := service.New(repo, auth, registration, metricsManifest{}, keys,
				service.SpecRules{CurrentVersion: spec.Version4, Normalize: spec.NormalizeV1, DatabaseInstallationID: installer})
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			source := databaseidentity.SourceID(installer, metricsAddress.AccountID, metricsAddress.ProjectID,
				metricsAddress.ApplicationID, metricsAddress.EnvironmentID, "primary")
			if tc.ownerReason != "" {
				svc, err = svc.WithDatabaseOrderStatus(func(_ context.Context, basis service.DatabaseOrderStatusBasis) (service.DatabaseOrderStatusObservation, error) {
					calls++
					if basis.InstallationID != installer || basis.Address != metricsAddress || basis.Revision != 1 ||
						basis.AssignmentGeneration != 3 || basis.RequestID != "primary" || basis.SourceID != source ||
						basis.Class != "postgres-small" || basis.SpecDigest == "" || basis.ProtectedTargetsDigest == "" {
						t.Fatalf("invalid owner query: %+v", basis)
					}
					if tc.ownerReason == "owner-error" {
						return service.DatabaseOrderStatusObservation{}, errors.New("private connection details")
					}
					now := time.Now()
					verified := service.DatabaseOrderStatusObservation{
						Basis: basis, Reason: dborderstatus.PostgreSQLReady, SQLReachable: true,
						AdmissionDecisionID: privateDecision, AdmissionSpecDigest: basis.SpecDigest,
						AdmissionRevision: 1, AdmissionAssignmentGeneration: 2,
						ObservedAt: now, FreshUntil: now.Add(time.Second),
					}
					switch tc.ownerReason {
					case dborderstatus.WaitingForResources, dborderstatus.ProvisioningFailed:
						verified.Reason, verified.SQLReachable = tc.ownerReason, false
					case "without-sql":
						verified.SQLReachable = false
					case "expired":
						verified.ObservedAt, verified.FreshUntil = now.Add(-time.Second), now
					case "wrong-scope":
						verified.Basis.Address.ProjectID = "foreign"
					case "wrong-digest":
						verified.AdmissionSpecDigest = basis.ProtectedTargetsDigest
					case "revoked":
						auth.allow = false
					case "changed":
						repo.generation++
					}
					return verified, nil
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			handler, err := New(svc, auth, false)
			if err != nil {
				t.Fatal(err)
			}
			path, query, _ := strings.Cut(tc.requestID, "?")
			target := "/iori/v1/environments/" + metricsAddress.EnvironmentID + "/databaseRequests/" + path + "/status"
			if query != "" {
				target += "?" + query
			}
			req := httptest.NewRequest(http.MethodGet, target, nil)
			req.Header.Set("Authorization", "Bearer unit-token")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			body := response.Body.String()
			if response.Code != tc.status || calls != tc.calls || response.Header().Get("Cache-Control") != "no-store" ||
				strings.Contains(body, privateDecision) || strings.Contains(body, "private connection details") {
				t.Fatalf("status %d, owner calls %d, body %s", response.Code, calls, body)
			}
			if tc.status != 200 {
				if strings.Contains(body, source) || strings.Contains(body, "PostgreSQLReady") {
					t.Fatalf("returned status without a current authorized read: %s", body)
				}
				return
			}
			var status dborderstatus.Status
			phase, action := dborderstatus.Condition(tc.reason)
			if err := json.Unmarshal(response.Body.Bytes(), &status); err != nil || status.Reason != tc.reason ||
				status.Phase != phase || status.NextAction != action || status.RequestID != "primary" ||
				status.SourceID != source || status.EnvironmentID != metricsAddress.EnvironmentID ||
				(status.ObservedAt != nil) != (phase != dborderstatus.Unknown) ||
				(status.FreshUntil != nil) != (phase != dborderstatus.Unknown) || len(auth.checks) != 2 {
				t.Fatalf("unexpected body=%s checks=%v error=%v", body, auth.checks, err)
			}
		})
	}
}
