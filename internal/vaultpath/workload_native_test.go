// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

func TestNativeWorkloadGuardBindsSignedScopeAndOriginalCredential(t *testing.T) {
	const body = `{"data":{"metadata":{"version":17,"destroyed":false,"deletion_time":""},"data":{"password":"selected","other":"unrelated"}}}`
	configured, trust := newHandlerTestWithOpenBao(t, http.MethodGet, http.StatusOK, body,
		&OpenBaoInline{AuthMount: "kaname-jwt", Role: "iori-workload"})
	trust.route.RawQuery = "version=17"
	config := workloadgrant.Config{InstallationID: "installation", ClusterID: "cluster-1",
		ProfileID: "profile-a", ProfileDigest: nativeTestDigest("a"), Audience: "https://guard.test",
		OAuthIssuer: trust.Issuer(), VaultAudience: trust.Audience(), Endpoint: trust.endpoint}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := workloadgrant.NewSigner(config, vaultgrant.SigningKey{Issuer: "delivery", KeyID: "key", Key: private})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := workloadgrant.NewVerifier(config, vaultgrant.RoleKey{Issuer: "delivery", KeyID: "key", Key: public})
	if err != nil {
		t.Fatal(err)
	}
	approval := nativeTestApproval(config)
	trust.actor = access.Actor{SubjectID: "service_account:" + approval.ServiceAccountID, ClientID: approval.ClientID,
		AccountID: approval.Scope.AccountID, ExpiresAt: time.Now().Add(time.Minute)}
	projection := &workloadRouteFixture{handlerTrust: trust}
	lookupErr := errors.New("private selection failure")
	finalErr := errors.New("private readback failure")
	var lookup string
	resolve := func(ctx context.Context, got workloadgrant.Approval) (NativeWorkloadScope, error) {
		trust.seen = append(trust.seen, "resolve scope")
		if deadline, ok := ctx.Deadline(); !ok || deadline.After(trust.deadline) || ctx.Err() != nil || got != approval {
			t.Fatal("scope resolver did not receive the signed approval within the proof window")
		}
		result := NativeWorkloadScope{Close: func() { trust.seen = append(trust.seen, "close scope") }}
		switch lookup {
		case "denied":
			return result, nil
		case "failed":
			return result, lookupErr
		}
		result.Projection = projection
		return result, nil
	}
	makeAuthority := func(got workloadgrant.Approval) (Authority, func(), error) {
		trust.seen = append(trust.seen, "open authority")
		if got != approval {
			t.Fatal("authority received a different workload scope")
		}
		return &requestWorkloadAuthority{handlerTrust: trust}, func() {
			trust.seen = append(trust.seen, "close authority")
		}, nil
	}
	guard, err := NewNativeWorkloadHandler(configured.config, verifier, resolve, makeAuthority, trust)
	if err != nil {
		t.Fatal(err)
	}
	scopeOnly := []string{"resolve scope", "close scope"}
	authenticated := []string{"resolve scope", "open authority", "authenticate"}
	finalCheck := []string{"resolve scope", "open authority", "authenticate", "fresh credential", "workload projection"}
	completed := append(slices.Clone(finalCheck), "consume")
	for _, tc := range []struct {
		name, lookup, final string
		version             string
		wrongProof          bool
		wrongToken          bool
		status              int
		steps               []string
		consumed, forwarded int32
	}{
		{name: "untrusted proof", wrongProof: true, status: http.StatusForbidden},
		{name: "wrong version", version: "18", status: http.StatusForbidden},
		{name: "initial scope denied", lookup: "denied", status: http.StatusForbidden, steps: scopeOnly},
		{name: "initial scope unavailable", lookup: "failed", status: http.StatusServiceUnavailable, steps: scopeOnly},
		{name: "signed credential differs", wrongToken: true, status: http.StatusForbidden, steps: authenticated},
		{name: "scope changed before use", final: "denied", status: http.StatusForbidden, steps: finalCheck},
		{name: "final scope unavailable", final: "failed", status: http.StatusServiceUnavailable, steps: finalCheck},
		{name: "exact active scope", status: http.StatusOK, steps: completed, consumed: 1, forwarded: 1},
		{name: "attempt replay", status: http.StatusConflict, steps: completed, consumed: 1, forwarded: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trust.seen = nil
			lookup = tc.lookup
			final := tc.final
			projection.allow = final != "denied"
			projection.projectionErr = nil
			if final == "failed" {
				projection.projectionErr = finalErr
			}
			now := time.Now().Truncate(time.Millisecond)
			trust.deadline = now.Add(2 * time.Second)
			digest := sha256.Sum256([]byte(handlerToken))
			if tc.wrongToken {
				digest = sha256.Sum256([]byte("other.token.digest"))
			}
			projection.request = workloadgrant.Request{AttemptID: handlerAttempt, StartedAt: now, Deadline: trust.deadline,
				Approval: approval, Endpoint: trust.endpoint, Reference: workloaddelivery.Reference{
					Path: strings.TrimPrefix(handlerPath, "/v1/"), Version: "17"},
				Keys: []string{"password"}, Token: vaultgrant.ProtectedToken{
					Actor: trust.actor, Issuer: config.OAuthIssuer, Audience: config.VaultAudience, Digest: digest},
			}
			proof, err := signer.Sign(now, projection.request)
			if err != nil {
				t.Fatal(err)
			}
			projection.proof = proof
			if tc.wrongProof {
				proof = handlerProof
			}
			version := tc.version
			if version == "" {
				version = "17"
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, handlerPath+"?version="+version, nil)
			req.TLS = handlerClientTLS(t)
			req.Header.Set(TokenHeader, "Bearer "+handlerToken)
			req.Header.Set(ProofHeader, proof)
			req.Header.Set(NamespaceHeader, handlerNamespace)
			resp := httptest.NewRecorder()
			guard.ServeHTTP(resp, req)
			wantSteps := slices.Clone(tc.steps)
			if slices.Contains(wantSteps, "open authority") {
				wantSteps = append(wantSteps, "close authority", "close scope")
			}
			if resp.Code != tc.status || !slices.Equal(trust.seen, wantSteps) ||
				trust.admissions.Load() != tc.consumed || trust.dispatched.Load() != tc.forwarded ||
				strings.Contains(resp.Body.String(), lookupErr.Error()) || strings.Contains(resp.Body.String(), finalErr.Error()) {
				t.Fatalf("status %d, consumed %d, Vault reads %d, steps %v; want status %d and steps %v",
					resp.Code, trust.admissions.Load(), trust.dispatched.Load(), trust.seen, tc.status, wantSteps)
			}
			if tc.status == http.StatusOK {
				var receipt workloadReceipt
				if !jwsv1.DecodeCanonical(resp.Body.Bytes(), &receipt) || !slices.Equal(receipt.Values, []string{"selected"}) {
					t.Fatal("verified workload read did not return the selected value")
				}
			}
		})
	}
}

type requestWorkloadAuthority struct {
	*handlerTrust
	authenticated bool
}

func (a *requestWorkloadAuthority) Authenticate(ctx context.Context, bearer string) (access.Actor, error) {
	actor, err := a.handlerTrust.Authenticate(ctx, bearer)
	a.authenticated = err == nil
	return actor, err
}

func (a *requestWorkloadAuthority) WithOriginalCredential(ctx context.Context, actor access.Actor, digest [sha256.Size]byte,
	preflight func(context.Context) error, use func(context.Context, []byte) error,
) error {
	if !a.authenticated {
		return access.ErrUnauthenticated
	}
	return a.handlerTrust.WithOriginalCredential(ctx, actor, digest, preflight, use)
}

func nativeTestDigest(char string) string { return "sha256:" + strings.Repeat(char, 64) }

func nativeTestApproval(config workloadgrant.Config) workloadgrant.Approval {
	const id = "00000000-0000-4000-8000-00000000000"
	return workloadgrant.Approval{
		Query: workloadgrant.ApprovalQuery{PodName: "sample-deployment-5fd-572nz", PodUID: id + "1", ProfileID: config.ProfileID,
			LaunchPlanDigest: nativeTestDigest("b"), MaterialDigest: nativeTestDigest("c")},
		Scope: workloaddelivery.Scope{InstallationID: config.InstallationID, ClusterID: config.ClusterID,
			AccountID: "account", ProjectID: "project", ApplicationID: "iap-0123456789abcdefg",
			EnvironmentID: "ien-0123456789abcdefg", ComponentID: "web", NamespaceUID: id + "2", ServiceAccountUID: id + "3",
			ProfileID: config.ProfileID, ProfileDigest: config.ProfileDigest, LaunchPlanDigest: nativeTestDigest("b"),
			VaultNamespace: config.Endpoint.Namespace, AssignmentGeneration: "2", Revision: "3"},
		AuditID: id + "4", PodOwnerUID: id + "5", RootControllerUID: id + "6",
		FenceTargetID: "owner-a", ProtectedTargetsDigest: nativeTestDigest("d"), FenceInventoryDigest: nativeTestDigest("e"),
		ACLDigest: nativeTestDigest("f"), Projection: vaultgrant.AppliedProjection{Revision: "4", Digest: nativeTestDigest("0")},
		ProfileTokenAudience: "https://delivery.test/profile", VaultAudience: config.VaultAudience,
		ServiceAccountID: "sva-native", ClientID: "key-native",
	}
}
