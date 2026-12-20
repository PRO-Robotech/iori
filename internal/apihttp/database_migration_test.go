// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	httpMigrationDecision = "670e4af4-199d-4cb6-bd4d-314555958bd2"
	httpMigrationDigest   = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	httpMigrationBody     = `{"targetDigest":"` + httpMigrationDigest + `","decisionId":"` + httpMigrationDecision + `"}`
)

type httpMigrationAuthority struct {
	t                                  *testing.T
	actor                              access.Actor
	calls                              int
	revoked, revokeDuringCall, replace bool
}

func (a *httpMigrationAuthority) Authenticate(_ context.Context, _ string) (access.Actor, error) {
	return a.actor, nil
}

func (a *httpMigrationAuthority) Check(_ context.Context, actor access.Actor, object, relation string) (bool, error) {
	a.t.Helper()
	if actor != a.actor || object != "iori_environment:"+metricsAddress.EnvironmentID ||
		(relation != "v_writespec" && relation != "v_readenvironment") {
		a.t.Fatalf("unexpected migration authorization %s %s", object, relation)
	}
	return !a.revoked || relation == "v_readenvironment", nil
}

func (a *httpMigrationAuthority) observe(ctx context.Context, actor access.Actor, address store.Address, minimum time.Duration) {
	a.t.Helper()
	deadline, ok := ctx.Deadline()
	if actor != a.actor || address != metricsAddress || !ok || time.Until(deadline) < minimum || deadline.After(actor.ExpiresAt) {
		a.t.Fatal("lost the original principal, address or bounded migration deadline")
	}
	a.calls++
	a.revoked = a.revokeDuringCall
}

func (a *httpMigrationAuthority) Preview(ctx context.Context, actor access.Actor, address store.Address) (*ioriv1.DatabaseMigrationPreview, error) {
	a.observe(ctx, actor, address, 7*time.Second)
	if a.replace {
		address.EnvironmentID = "ien-00000000000000009"
	}
	return &ioriv1.DatabaseMigrationPreview{EnvironmentId: address.EnvironmentID, Revision: 9007199254740993, TargetDigest: httpMigrationDigest}, nil
}

func (a *httpMigrationAuthority) Approve(ctx context.Context, actor access.Actor, address store.Address, digest, decision string) (*ioriv1.DatabaseMigrationApproval, error) {
	a.observe(ctx, actor, address, 15*time.Second)
	if digest != httpMigrationDigest || decision != httpMigrationDecision {
		a.t.Fatal("changed the approved target or decision ID")
	}
	if a.replace {
		digest = "sha256:" + strings.Repeat("a", 64)
	}
	return &ioriv1.DatabaseMigrationApproval{EnvironmentId: address.EnvironmentID, TargetDigest: digest, DecisionId: decision,
		IssuedAt: "2026-12-20T16:00:00Z", ExpiresAt: "2026-12-20T16:01:00Z"}, nil
}

func newHTTPMigration(t *testing.T) (http.Handler, *httpMigrationAuthority) {
	t.Helper()
	auth := &httpMigrationAuthority{t: t, actor: access.Actor{SubjectID: "user:usr00000000000000001", ClientID: "portal",
		AccountID: metricsAddress.AccountID, Level: 2, ExpiresAt: time.Now().Add(time.Minute)}}
	repo := &databaseStatusTestRepository{workloadLogRepository: workloadLogRepository{metricsRepository{address: metricsAddress}}, generation: 3}
	keys, err := service.NewPreconditionKeys("v1", map[string][]byte{"v1": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	registration := metricsRegistration(func(_ context.Context, addr store.Address) (bool, error) { return addr == metricsAddress, nil })
	svc, err := service.New(repo, auth, registration, metricsManifest{}, keys,
		service.SpecRules{CurrentVersion: spec.Version4, Normalize: spec.NormalizeV1, DatabaseInstallationID: "iori-mvp"})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithDatabaseOrderStatus(func(_ context.Context, _ service.DatabaseOrderStatusBasis) (service.DatabaseOrderStatusObservation, error) {
		t.Fatal("HTTP request attempted a raw database status lookup")
		return service.DatabaseOrderStatusObservation{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithDatabaseMigration(auth)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := New(svc, auth, false)
	if err != nil {
		t.Fatal(err)
	}
	return handler, auth
}

func callMigrationHTTP(handler http.Handler, method, suffix, body, key string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/iori/v1/environments/"+metricsAddress.EnvironmentID+"/databaseMigration"+suffix, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer unit-token")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	r := httptest.NewRecorder()
	handler.ServeHTTP(r, req)
	return r
}

func TestPublicDatabaseMigrationUsesExactDecisionAndReceipt(t *testing.T) {
	h, auth := newHTTPMigration(t)
	auth.actor.AccountID = ""
	preview := callMigrationHTTP(h, "GET", "", "", "")
	if preview.Code != 200 || !strings.Contains(preview.Body.String(), `"revision":"9007199254740993"`) ||
		!strings.Contains(preview.Body.String(), httpMigrationDigest) || preview.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("preview %d %s", preview.Code, preview.Body.String())
	}
	first := callMigrationHTTP(h, "POST", ":approve", httpMigrationBody, httpMigrationDecision)
	second := callMigrationHTTP(h, "POST", ":approve", httpMigrationBody, httpMigrationDecision)
	if first.Code != 200 || second.Code != 200 || auth.calls != 3 || first.Body.String() != second.Body.String() ||
		!strings.Contains(first.Body.String(), httpMigrationDecision) || !strings.Contains(first.Body.String(), "2026-12-20T16:01:00Z") {
		t.Fatalf("approval %d %s, retry %d %s", first.Code, first.Body.String(), second.Code, second.Body.String())
	}
}

func TestPublicDatabaseMigrationRejectsExtraAuthorityAndRevocation(t *testing.T) {
	for _, tc := range []struct {
		name, method, suffix, body, key string
		status, calls                   int
	}{
		{"query", "GET", "?sourceId=foreign", "", "", 400, 0},
		{"unexpected body", "GET", "", "{}", "", 400, 0},
		{"missing key", "POST", ":approve", httpMigrationBody, "", 400, 0},
		{"different key", "POST", ":approve", httpMigrationBody, "670e4af4-199d-4cb6-bd4d-314555958bd3", 400, 0},
		{"embedded credentials", "POST", ":approve", `{"password":"value",` + httpMigrationBody[1:], httpMigrationDecision, 400, 0},
		{"duplicate field", "POST", ":approve", `{"targetDigest":"x",` + httpMigrationBody[1:], httpMigrationDecision, 400, 0},
		{"foreign target", "POST", ":approve", `{"databaseEnvironmentId":"other",` + httpMigrationBody[1:], httpMigrationDecision, 400, 0},
		{"invalid digest", "POST", ":approve", strings.Replace(httpMigrationBody, httpMigrationDigest, "latest", 1), httpMigrationDecision, 400, 0},
		{"service account", "GET", "", "", "", 403, 0},
		{"foreign account", "POST", ":approve", httpMigrationBody, httpMigrationDecision, 404, 0},
		{"permission denied", "POST", ":approve", httpMigrationBody, httpMigrationDecision, 403, 0},
		{"preview revoked", "GET", "", "", "", 403, 1},
		{"approval revoked", "POST", ":approve", httpMigrationBody, httpMigrationDecision, 403, 1},
		{"preview replaced", "GET", "", "", "", 503, 1},
		{"approval replaced", "POST", ":approve", httpMigrationBody, httpMigrationDecision, 503, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, a := newHTTPMigration(t)
			switch tc.name {
			case "service account":
				a.actor.SubjectID = "service_account:sva00000000000000009"
			case "foreign account":
				a.actor.AccountID = "acc00000000000000009"
			case "permission denied":
				a.revoked = true
			case "preview revoked", "approval revoked":
				a.revokeDuringCall = true
			case "preview replaced", "approval replaced":
				a.replace = true
			}
			response := callMigrationHTTP(h, tc.method, tc.suffix, tc.body, tc.key)
			if response.Code != tc.status || a.calls != tc.calls || strings.Contains(response.Body.String(), httpMigrationDigest) ||
				strings.Contains(response.Body.String(), httpMigrationDecision) {
				t.Fatalf("status %d, calls %d, body %s", response.Code, a.calls, response.Body.String())
			}
		})
	}
}
