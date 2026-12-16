// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/guardtiming"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

type workloadRouteFixture struct {
	*handlerTrust
	request       workloadgrant.Request
	allow         bool
	projectionErr error
	proof         string
}

func (f *workloadRouteFixture) Verify(_ time.Time, compact string, token vaultgrant.ProtectedToken) (workloadgrant.Request, error) {
	f.seen = append(f.seen, "workload proof")
	if compact != handlerProof || token.Actor != f.actor || token.Issuer != f.Issuer() || token.Audience != f.Audience() ||
		token.Digest != sha256.Sum256([]byte(handlerToken)) {
		return workloadgrant.Request{}, workloadgrant.ErrProof
	}
	verified := f.request
	verified.Token = token
	return verified, nil
}

func (f *workloadRouteFixture) ConfirmWorkloadRead(ctx context.Context, req workloadgrant.Request, digest string) (bool, error) {
	f.seen = append(f.seen, "workload projection")
	tokenDigest := sha256.Sum256([]byte(handlerToken))
	proof := f.proof
	if proof == "" {
		proof = handlerProof
	}
	proofDigest := sha256.Sum256([]byte(proof))
	verifiedToken := vaultgrant.ProtectedToken{Actor: f.actor, Issuer: f.Issuer(), Audience: f.Audience(), Digest: tokenDigest}
	if ctx.Err() != nil || req.AttemptID != f.request.AttemptID || req.Reference != f.request.Reference ||
		req.Approval != f.request.Approval || req.Endpoint != f.request.Endpoint || !req.Deadline.Equal(f.request.Deadline) ||
		req.Token != verifiedToken || !slices.Equal(req.Keys, f.request.Keys) || digest != "sha256:"+hex.EncodeToString(proofDigest[:]) {
		f.t.Fatal("guard did not pass the complete verified proof and exact digest")
	}
	return f.allow, f.projectionErr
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
	if inline != nil {
		base.config.WorkloadTiming = guardtiming.NewSink(t.Context(), slog.New(slog.NewJSONHandler(io.Discard, nil)))
	}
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
	fixture.allow = true
	fixture.projectionErr = errors.New("internal observation failure")
	unavailable := httptest.NewRecorder()
	guard.ServeHTTP(unavailable, request("version=17"))
	if unavailable.Code != http.StatusServiceUnavailable || fixture.admissions.Load() != 0 || fixture.dispatched.Load() != 0 ||
		strings.Contains(unavailable.Body.String(), fixture.projectionErr.Error()) {
		t.Fatal("unavailable projection reached the attempt ledger or leaked diagnostic data")
	}
	fixture.projectionErr = nil
	fixture.seen = nil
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
	consumes := fixture.admissions.Load()
	for _, test := range []struct {
		failure error
		status  int
	}{
		{status: http.StatusForbidden},
		{failure: errors.New("observation dependency unavailable"), status: http.StatusServiceUnavailable},
	} {
		fixture.allow, fixture.projectionErr = false, test.failure
		blocked := httptest.NewRecorder()
		guard.ServeHTTP(blocked, request("version=17"))
		if blocked.Code != test.status || fixture.admissions.Load() != consumes || fixture.dispatched.Load() != 1 {
			t.Fatal("replay bypassed a fresh denied or unavailable observation")
		}
	}
}

type scopedWorkloadProjectionFunc func(context.Context, workloadgrant.Request, string) (bool, error)

func (f scopedWorkloadProjectionFunc) ConfirmScopedWorkloadRead(ctx context.Context, req workloadgrant.Request, proof string) (bool, error) {
	return f(ctx, req, proof)
}

func TestScopedWorkloadGuardPassesCompactProofAfterRouteAndCredential(t *testing.T) {
	const body = `{"data":{"metadata":{"version":17,"destroyed":false,"deletion_time":""},"data":{"password":"selected","other":"unrelated"}}}`
	base, trust := newHandlerTestWithOpenBao(t, http.MethodGet, http.StatusOK, body, nil)
	trust.route.RawQuery = "version=17"
	fixture := &workloadRouteFixture{handlerTrust: trust, request: workloadgrant.Request{
		AttemptID: handlerAttempt, Deadline: trust.deadline, Keys: []string{"password"}, Endpoint: trust.endpoint,
		Reference: workloaddelivery.Reference{Path: strings.TrimPrefix(handlerPath, "/v1/"), Version: "17"},
	}}
	var calls int
	var allow bool
	var observeErr error
	projection := scopedWorkloadProjectionFunc(func(ctx context.Context, req workloadgrant.Request, proof string) (bool, error) {
		calls++
		fixture.seen = append(fixture.seen, "scoped observation")
		if proof != handlerProof || req.AttemptID != fixture.request.AttemptID || req.Reference != fixture.request.Reference ||
			req.Endpoint != fixture.request.Endpoint || req.Token.Actor != trust.actor ||
			req.Token.Digest != sha256.Sum256([]byte(handlerToken)) || !slices.Equal(req.Keys, fixture.request.Keys) ||
			ctx.Err() != nil {
			t.Fatal("scoped observation did not receive the original checked request and compact proof")
		}
		req.Keys[0] = "observer-local"
		return allow, observeErr
	})
	guard, err := NewScopedWorkloadHandler(base.config, fixture, fixture, projection, fixture)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewScopedWorkloadHandler(base.config, fixture, fixture, scopedWorkloadProjectionFunc(nil), fixture); !errors.Is(err, errRouteConfig) {
		t.Fatal("scoped route accepted a missing observation capability")
	}
	request := func(version, token, proof string) *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, handlerPath+"?version="+version, nil)
		r.TLS = handlerClientTLS(t)
		r.Header.Set(TokenHeader, "Bearer "+token)
		r.Header.Set(ProofHeader, proof)
		r.Header.Set(NamespaceHeader, handlerNamespace)
		return r
	}
	for _, test := range []struct {
		request *http.Request
		status  int
		authErr error
	}{
		{request("18", handlerToken, handlerProof), http.StatusForbidden, nil},
		{request("17", handlerToken, handlerProof), http.StatusUnauthorized, access.ErrUnauthenticated},
		{request("17", handlerToken, "other.signed.proof"), http.StatusForbidden, nil},
	} {
		fixture.authErr = test.authErr
		response := httptest.NewRecorder()
		guard.ServeHTTP(response, test.request)
		if response.Code != test.status || calls != 0 || trust.admissions.Load() != 0 || trust.dispatched.Load() != 0 {
			t.Fatalf("unverified request reached observation or Vault: HTTP %d, want %d", response.Code, test.status)
		}
	}
	for _, test := range []struct {
		err    error
		status int
	}{
		{nil, http.StatusForbidden},
		{errors.New("observation close failed"), http.StatusServiceUnavailable},
	} {
		observeErr = test.err
		response := httptest.NewRecorder()
		guard.ServeHTTP(response, request("17", handlerToken, handlerProof))
		if response.Code != test.status || trust.admissions.Load() != 0 || trust.dispatched.Load() != 0 {
			t.Fatalf("unconfirmed observation reached Vault: HTTP %d, want %d", response.Code, test.status)
		}
	}
	fixture.seen = nil
	allow, observeErr = true, nil
	response := httptest.NewRecorder()
	guard.ServeHTTP(response, request("17", handlerToken, handlerProof))
	var receipt workloadReceipt
	if response.Code != http.StatusOK || !jwsv1.DecodeCanonical(response.Body.Bytes(), &receipt) ||
		!slices.Equal(receipt.Values, []string{"selected"}) || calls != 3 || trust.admissions.Load() != 1 ||
		trust.dispatched.Load() != 1 || !slices.Equal(fixture.seen, []string{"authenticate", "workload proof", "fresh credential", "scoped observation", "consume"}) {
		t.Fatalf("scoped observation did not release one unchanged read: HTTP %d", response.Code)
	}
}
