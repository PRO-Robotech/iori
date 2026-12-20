// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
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
		result.Projection = func(ctx context.Context, req workloadgrant.Request, digest string) (time.Time, error) {
			allowed, err := projection.ConfirmWorkloadRead(ctx, req, digest)
			if err != nil || !allowed {
				return time.Time{}, err
			}
			if lookup == "expired" {
				return time.Now().Add(-time.Millisecond), nil
			}
			return trust.actor.ExpiresAt, nil
		}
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
	ledger := &nativeTestLedger{handlerTrust: trust}
	guard, err := NewNativeWorkloadHandler(configured.config, verifier, resolve, makeAuthority, ledger)
	if err != nil {
		t.Fatal(err)
	}
	scopeOnly := []string{"resolve scope", "close scope"}
	authenticated := []string{"resolve scope", "open authority", "authenticate"}
	finalCheck := []string{"resolve scope", "open authority", "authenticate", "workload projection"}
	rechecked := append(slices.Clone(finalCheck), "authenticate")
	completed := append(slices.Clone(rechecked), "fresh credential", "consume")
	for _, tc := range []struct {
		name, lookup, final, closing string
		version                      string
		wrongProof                   bool
		wrongToken                   bool
		status                       int
		steps                        []string
		consumed, forwarded          int32
	}{
		{name: "legacy GET", closing: "get", status: http.StatusMethodNotAllowed},
		{name: "fixed body", closing: "fixed", status: http.StatusBadRequest},
		{name: "untrusted proof", wrongProof: true, status: http.StatusForbidden},
		{name: "wrong version", version: "18", status: http.StatusForbidden},
		{name: "initial scope denied", lookup: "denied", status: http.StatusForbidden, steps: scopeOnly},
		{name: "initial scope unavailable", lookup: "failed", status: http.StatusServiceUnavailable, steps: scopeOnly},
		{name: "signed credential differs", wrongToken: true, status: http.StatusForbidden, steps: authenticated},
		{name: "expired enrollment", lookup: "expired", status: http.StatusForbidden, steps: finalCheck},
		{name: "scope changed before use", final: "denied", status: http.StatusForbidden, steps: finalCheck},
		{name: "final scope unavailable", final: "failed", status: http.StatusServiceUnavailable, steps: finalCheck},
		{name: "opening proof is not a read", closing: "opening", status: http.StatusForbidden, steps: finalCheck},
		{name: "empty", closing: "empty", status: http.StatusForbidden, steps: finalCheck},
		{name: "oversized", closing: "oversized", status: http.StatusForbidden, steps: finalCheck},
		{name: "trailers", closing: "trailer", status: http.StatusForbidden, steps: finalCheck},
		{name: "other challenge", closing: "mismatch", status: http.StatusForbidden, steps: finalCheck},
		{name: "other keys", closing: "keys", status: http.StatusForbidden, steps: finalCheck},
		{name: "other version", closing: "version", status: http.StatusForbidden, steps: finalCheck},
		{name: "other approval", closing: "approval", status: http.StatusForbidden, steps: finalCheck},
		{name: "other credential", closing: "credential", status: http.StatusForbidden, steps: rechecked},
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
			proof, err := signer.SignObservation(now, projection.request)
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
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, handlerPath+"?version="+version, strings.NewReader("pending"))
			req.ContentLength = -1
			req.TransferEncoding = []string{"chunked"}
			req.Header.Set("Content-Type", "application/jose")
			switch tc.closing {
			case "get":
				req.Method = http.MethodGet
			case "fixed":
				req.ContentLength = 7
			}
			req.TLS = handlerClientTLS(t)
			req.Header.Set(TokenHeader, "Bearer "+handlerToken)
			req.Header.Set(ProofHeader, proof)
			req.Header.Set(NamespaceHeader, handlerNamespace)
			resp := &nativeTestRecorder{ResponseRecorder: httptest.NewRecorder(), challenge: func(nonce string) {
				if !jwsv1.ValidJTI(nonce) || nonce == handlerAttempt || !slices.Equal(trust.seen, finalCheck) {
					t.Fatal("challenge issued before completing the exact metadata check")
				}
				closing := nativeClosingOperation(req.Context(), projection.request, nonce, time.Now())
				ledger.expected = closing
				switch tc.closing {
				case "mismatch":
					closing.AttemptID = nativeDispatchTestNonce
				case "keys":
					closing.Keys = []string{"other"}
				case "version":
					closing.Reference.Version = "18"
				case "approval":
					closing.Approval.Query.PodName = "other-pod"
				case "credential":
					closing.Token.Digest = sha256.Sum256([]byte("other.token.digest"))
				case "trailer":
					req.Trailer = http.Header{"Other": []string{"other"}}
				}
				reply, err := signer.Sign(time.Now(), closing)
				if err != nil {
					t.Fatal(err)
				}
				switch tc.closing {
				case "opening":
					reply = proof
				case "empty":
					reply = ""
				case "oversized":
					reply = strings.Repeat("x", workloadgrant.MaxProofBytes+1)
				}
				req.Body = io.NopCloser(strings.NewReader(reply))
			}}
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
				if !jwsv1.DecodeCanonical(resp.Body.Bytes(), &receipt) || receipt.AttemptID != ledger.expected.AttemptID ||
					len(resp.Header().Values(nativeWorkloadChallengeHeader)) != 0 || !slices.Equal(receipt.Values, []string{"selected"}) {
					t.Fatal("verified workload read did not return the selected value")
				}
			}
		})
	}
	t.Run("native client and Guard complete after the opening window", func(t *testing.T) {
		trust.seen = nil
		trust.admissions.Store(0)
		trust.dispatched.Store(0)
		ledger.expected = workloadgrant.Request{}
		lookup = ""
		configured.config.CallerURI = dispatchTestCaller
		slow := func(ctx context.Context, got workloadgrant.Approval) (NativeWorkloadScope, error) {
			scope, err := resolve(ctx, got)
			scope.Projection = (&nativeDelayedProjection{projection}).observe
			return scope, err
		}
		live, err := NewNativeWorkloadHandler(configured.config, verifier, slow, makeAuthority, ledger)
		if err != nil {
			t.Fatal(err)
		}
		cfg := dispatchTestTLS(t, live.ServeHTTP)
		cfg.Endpoint = trust.endpoint
		client, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().Truncate(time.Millisecond)
		trust.deadline = now.Add(3 * time.Second)
		projection.request.StartedAt = now
		projection.request.Deadline = trust.deadline
		projection.proof, err = signer.SignObservation(now, projection.request)
		if err != nil {
			t.Fatal(err)
		}
		values, err := client.DispatchNativeWorkload(t.Context(), projection.request, projection.proof, []byte(handlerToken), signer)
		if err != nil || !slices.Equal(values, []string{"selected"}) || trust.admissions.Load() != 1 || trust.dispatched.Load() != 1 ||
			!time.Now().After(trust.deadline) {
			t.Fatalf("full native dispatch failed: %v, selected=%d, consumed=%d, forwarded=%d", err, len(values), trust.admissions.Load(), trust.dispatched.Load())
		}
	})
	t.Run("installed Job uses the same guarded HTTPS challenge", func(t *testing.T) {
		trust.seen = nil
		trust.admissions.Store(0)
		trust.dispatched.Store(0)
		ledger.expected = workloadgrant.Request{}
		lookup = ""
		jobConfig := config
		jobConfig.InstallationID, jobConfig.ClusterID, jobConfig.AllowNativeJobs = "iori-mvp", "iori-kind", true
		trust.endpoint.Namespace = ""
		jobConfig.Endpoint, configured.config.Endpoint = trust.endpoint, trust.endpoint
		approval = nativeTestApproval(jobConfig)
		approval.FenceTargetID = "native-jobs"
		scope := approval.Scope
		const runKey = "reviewed-run"
		key := jobledger.Key{InstallationID: scope.InstallationID, ComponentID: scope.ComponentID, RunKey: runKey,
			Address: store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}}
		approval.PodOwnerUID, approval.RootControllerUID = "66b907b1-8bc2-4b38-a918-b3546aeddc10", "66b907b1-8bc2-4b38-a918-b3546aeddc10"
		approval.Job = workloadgrant.JobProvenance{OwnerID: "native-jobs", TargetID: "native-jobs", ControllerID: "controller",
			RunKey: runKey, Name: jobledger.JobName(key), UID: approval.RootControllerUID, ChangeDigest: nativeTestDigest("a"), DefinitionDigest: nativeTestDigest("b")}
		signer, err := workloadgrant.NewSigner(jobConfig, vaultgrant.SigningKey{Issuer: "delivery", KeyID: "key", Key: private})
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().Truncate(time.Millisecond)
		trust.deadline = now.Add(3 * time.Second)
		projection.request.Approval, projection.request.StartedAt, projection.request.Deadline = approval, now, trust.deadline
		projection.request.Endpoint = trust.endpoint
		projection.proof, err = signer.SignObservation(now, projection.request)
		if err != nil {
			t.Fatal(err)
		}
		withDatabase := projection.request
		withDatabase.DatabaseBindingDigests = []string{nativeTestDigest("c")}
		if _, err := signer.SignObservation(now, withDatabase); err == nil {
			t.Fatal("ordinary native Job acquired database delivery")
		}
		for _, enabled := range []bool{false, true} {
			jobConfig.AllowNativeJobs = enabled
			verifier, err := workloadgrant.NewVerifier(jobConfig, vaultgrant.RoleKey{Issuer: "delivery", KeyID: "key", Key: public})
			if err != nil {
				t.Fatal(err)
			}
			live, err := NewNativeWorkloadHandler(configured.config, verifier, resolve, makeAuthority, ledger)
			if err != nil {
				t.Fatal(err)
			}
			cfg := dispatchTestTLS(t, live.ServeHTTP)
			cfg.Endpoint = trust.endpoint
			client, err := NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			values, err := client.DispatchNativeWorkload(t.Context(), projection.request, projection.proof, []byte(handlerToken), signer)
			if !enabled && (err == nil || values != nil || trust.admissions.Load() != 0 || trust.dispatched.Load() != 0) {
				t.Fatal("Job crossed the Deployment-only guard")
			}
			if enabled && (err != nil || !slices.Equal(values, []string{"selected"}) || trust.admissions.Load() != 1 || trust.dispatched.Load() != 1) {
				t.Fatalf("native Job did not receive exactly one confirmed read: %v", err)
			}
		}
	})
}

type nativeTestRecorder struct {
	*httptest.ResponseRecorder
	challenge                   func(string)
	readDeadline, writeDeadline time.Time
}

func (r *nativeTestRecorder) EnableFullDuplex() error { return nil }
func (r *nativeTestRecorder) SetReadDeadline(deadline time.Time) error {
	r.readDeadline = deadline
	return nil
}
func (r *nativeTestRecorder) SetWriteDeadline(deadline time.Time) error {
	r.writeDeadline = deadline
	return nil
}
func (r *nativeTestRecorder) WriteHeader(code int) {
	if code == http.StatusEarlyHints {
		r.challenge(r.Header().Get(nativeWorkloadChallengeHeader))
		return
	}
	r.ResponseRecorder.WriteHeader(code)
}

type nativeTestLedger struct {
	*handlerTrust
	expected workloadgrant.Request
}

func (l *nativeTestLedger) Consume(ctx context.Context, id string, expires time.Time) (bool, error) {
	l.seen = append(l.seen, "consume")
	if ctx.Err() != nil || !jwsv1.ValidJTI(id) || id == handlerAttempt || !time.Now().Before(expires) ||
		(l.expected.AttemptID != "" && (id != l.expected.AttemptID || !expires.Equal(l.expected.Deadline))) {
		l.t.Error("ledger did not receive the closing proof attempt and expiry")
		return false, nil
	}
	return l.admissions.CompareAndSwap(0, 1), nil
}

type nativeDelayedProjection struct{ *workloadRouteFixture }

func (d *nativeDelayedProjection) observe(ctx context.Context, req workloadgrant.Request, digest string) (time.Time, error) {
	timer := time.NewTimer(time.Until(req.Deadline.Add(20 * time.Millisecond)))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return time.Time{}, ctx.Err()
	case <-timer.C:
	}
	if d.admissions.Load() != 0 || d.dispatched.Load() != 0 {
		d.t.Error("effect before closing proof")
	}
	allowed, err := d.workloadRouteFixture.ConfirmWorkloadRead(ctx, req, digest)
	if err != nil || !allowed {
		return time.Time{}, err
	}
	return d.actor.ExpiresAt, nil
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
