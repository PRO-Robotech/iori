// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

type workloadRouteFixture struct {
	*handlerTrust
	request workloadgrant.Request
	allow   bool
}

func (f *workloadRouteFixture) Verify(_ time.Time, compact string, token vaultgrant.ProtectedToken) (workloadgrant.Request, error) {
	f.seen = append(f.seen, "workload proof")
	if compact != handlerProof || token.Actor != f.actor || token.Issuer != f.Issuer() || token.Audience != f.Audience() ||
		token.Digest != sha256.Sum256([]byte(handlerToken)) {
		return workloadgrant.Request{}, workloadgrant.ErrProof
	}
	return f.request, nil
}

func (f *workloadRouteFixture) ConfirmWorkloadRead(ctx context.Context, req workloadgrant.Request, digest string) (bool, error) {
	f.seen = append(f.seen, "workload projection")
	if ctx.Err() != nil || req.AttemptID != f.request.AttemptID || req.Reference != f.request.Reference ||
		!slices.Equal(req.Keys, f.request.Keys) || !workloaddelivery.ValidMaterialDigest(digest) {
		f.t.Fatal("guard did not check the precise signed workload reference")
	}
	return f.allow, nil
}

func TestWorkloadGuardUsesExactVersionAndReturnsSelectedValues(t *testing.T) {
	t.Run("Vault", func(t *testing.T) {
		testWorkloadGuardExactVersion(t, nil)
	})
	t.Run("OpenBao", func(t *testing.T) {
		testWorkloadGuardExactVersion(t, &OpenBaoInline{AuthMount: "kaname-jwt", Role: "iori-workload"})
	})
}

func testWorkloadGuardExactVersion(t *testing.T, inline *OpenBaoInline) {
	t.Helper()
	const body = `{"data":{"metadata":{"version":17,"destroyed":false,"deletion_time":""},"data":{"password":"selected","user":"","other":"unrelated"}}}`
	base, trust := newHandlerTestWithOpenBao(t, http.MethodGet, http.StatusOK, body, inline)
	trust.route.RawQuery = "version=17"
	fixture := &workloadRouteFixture{handlerTrust: trust, allow: true, request: workloadgrant.Request{
		AttemptID: handlerAttempt, Deadline: trust.deadline, Keys: []string{"password", "user"}, Endpoint: trust.endpoint,
		Reference: workloaddelivery.Reference{Path: strings.TrimPrefix(handlerPath, "/v1/"), Version: "17"},
	}}
	guard, err := NewWorkloadHandler(base.config, fixture, fixture, fixture, fixture)
	if err != nil {
		t.Fatal(err)
	}
	if base.config.OpenBao != nil {
		base.config.OpenBao.Role = "other-role"
	}
	request := func(query string) *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, handlerPath+"?"+query, nil)
		r.TLS = handlerClientTLS(t)
		r.Header.Set(TokenHeader, "Bearer "+handlerToken)
		r.Header.Set(ProofHeader, handlerProof)
		r.Header.Set(NamespaceHeader, handlerNamespace)
		r.Header.Set("X-Vault-Inline-Auth-Parameter-Role", "untrusted")
		return r
	}
	for _, badQuery := range []string{"version=1", "version=017", "version=17&version=17"} {
		res := httptest.NewRecorder()
		guard.ServeHTTP(res, request(badQuery))
		if res.Code != http.StatusForbidden || fixture.admissions.Load() != 0 || fixture.dispatched.Load() != 0 {
			t.Fatal("altered request reached the attempt ledger or Vault")
		}
	}
	fixture.allow = false
	denied := httptest.NewRecorder()
	guard.ServeHTTP(denied, request("version=17"))
	if denied.Code != http.StatusForbidden || fixture.admissions.Load() != 0 || fixture.dispatched.Load() != 0 {
		t.Fatal("revoked projection reached the attempt ledger or Vault")
	}
	fixture.request.Endpoint.Origin = "https://other-vault.test"
	wrongEndpoint := httptest.NewRecorder()
	guard.ServeHTTP(wrongEndpoint, request("version=17"))
	if wrongEndpoint.Code != http.StatusForbidden || fixture.admissions.Load() != 0 || fixture.dispatched.Load() != 0 {
		t.Fatal("proof for another Vault reached the attempt ledger or Vault")
	}
	fixture.request.Endpoint = trust.endpoint
	fixture.seen = nil
	fixture.allow = true
	res := httptest.NewRecorder()
	guard.ServeHTTP(res, request("version=17"))
	var receipt workloadReceipt
	if res.Code != http.StatusOK || !jwsv1.DecodeCanonical(res.Body.Bytes(), &receipt) ||
		receipt.AttemptID != handlerAttempt || receipt.VaultVersion != "17" || !slices.Equal(receipt.Values, []string{"selected", ""}) ||
		strings.Contains(res.Body.String(), "unrelated") || fixture.dispatched.Load() != 1 ||
		!slices.Equal(fixture.seen, []string{"authenticate", "workload proof", "fresh credential", "workload projection", "consume"}) {
		t.Fatalf("guard did not return one admitted exact version read, status %d", res.Code)
	}
	replay := httptest.NewRecorder()
	guard.ServeHTTP(replay, request("version=17"))
	if replay.Code != http.StatusConflict || fixture.dispatched.Load() != 1 || strings.Contains(replay.Body.String(), "selected") {
		t.Fatal("reused attempt returned data or reached Vault")
	}
}
