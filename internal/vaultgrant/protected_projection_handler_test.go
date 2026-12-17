// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/guardtiming"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestProtectedProjectionHandlerChecksAuthorityAndReadBackOverMTLS(t *testing.T) {
	f := newIssuerFixtureForMode(t, false, vaultkv.AuthKanameJWT)
	scope := f.scope
	const caller = "spiffe://test.example/iori/role-reader"
	const audience = "iori-projection-proof"
	for _, test := range []struct {
		name          string
		authority     string
		unconfirmed   bool
		pendingACL    bool
		pending       bool
		otherSubject  bool
		foreignSigner bool
		foreignPeer   bool
		atDeadline    bool
		cancelAtClose bool
		wantChecks    int32
		wantReads     int32
		wantConfirm   int32
		wantPending   bool
	}{
		{name: "exact proof", wantChecks: 2, wantReads: 1, wantConfirm: 1},
		{name: "signed response at deadline", atDeadline: true, wantChecks: 2, wantReads: 1, wantConfirm: 1},
		{name: "revoked during read-back", authority: "revoked", wantChecks: 2, wantReads: 1},
		{name: "reused result changes during recheck", authority: "drift", wantChecks: 2, wantReads: 1},
		{name: "mismatched source", authority: "mismatch", wantChecks: 1},
		{name: "unconfirmed ACL", unconfirmed: true, wantChecks: 1, wantReads: 1},
		{name: "pending authorized Config ACL", pendingACL: true, wantPending: true, wantChecks: 2, wantReads: 1},
		{name: "pending ACL with revoked candidate", pendingACL: true, authority: "revoked", wantChecks: 2, wantReads: 1},
		{name: "pending ACL with changed candidate", pendingACL: true, authority: "drift", wantChecks: 2, wantReads: 1},
		{name: "pending ACL with mismatched candidate", pendingACL: true, authority: "mismatch", wantChecks: 1},
		{name: "service account pending ACL", pendingACL: true, otherSubject: true, wantChecks: 1, wantReads: 1},
		{name: "untrusted pending ACL", pendingACL: true, foreignSigner: true, wantChecks: 2, wantReads: 1},
		{name: "ACL became pending during final IAM check", pending: true, wantChecks: 2, wantReads: 1, wantConfirm: 1},
		{name: "canceled after matching final journal read", cancelAtClose: true, wantChecks: 2, wantReads: 1, wantConfirm: 1},
		{name: "foreign peer", foreignPeer: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			scope := scope
			if test.otherSubject {
				scope.SubjectID = "service_account:fixture"
			}
			var checks, reads, confirms atomic.Int32
			var pending atomic.Bool
			var proofContext context.Context
			var cancelRequest context.CancelFunc
			var opening *ProjectionCandidate
			candidate := projectionCandidateFunc(func(_ context.Context, request ProjectionCandidateRequest) (*ProjectionCandidate, error) {
				count := checks.Add(1)
				if count == 2 && reads.Load() != 1 {
					t.Error("fresh candidate checked before native read-back")
				}
				if test.authority == "revoked" && count == 2 {
					return nil, nil
				}
				if test.authority == "drift" && count == 2 {
					opening.RegistrationSourceVersion = "changed"
					return opening, nil
				}
				if test.pending && count == 2 {
					pending.Store(true)
				}
				if request.Scope.SubjectID != scope.SubjectID || request.Scope.ClientID != scope.ClientID ||
					request.Scope.ResourceVersion != scope.Version || request.ProfileDigest != scope.VaultProfileDigest {
					t.Error("private authority received mismatched candidate selector")
				}
				result := &ProjectionCandidate{Scope: request.Scope, Operation: scope.Operation, VaultPath: scope.VaultPath,
					ACL: scope.ACL, ACLDigest: scope.ACLDigest, ScopeDigest: scope.RoleDigest, Role: scope.Role, Policy: scope.Policy}
				if test.authority == "mismatch" {
					result.ACL.Path += "/foreign"
				}
				opening = result
				return result, nil
			})
			want := AppliedProjection{Revision: "14", Digest: issuerTestDigest("current native projection")}
			applied := projectionAppliedFuncs{read: func(_ context.Context, installation, profile, subject string, acl ACLProfile) (AppliedProjection, error) {
				reads.Add(1)
				if checks.Load() != 1 {
					t.Error("native read-back did not follow the first candidate check")
				}
				if installation != scope.InstallationID || profile != scope.VaultProfileDigest || subject != scope.SubjectID || acl != scope.ACL {
					t.Error("native proof received mismatched canonical ACL")
				}
				if test.unconfirmed {
					return AppliedProjection{}, vaultkv.ErrUnavailable
				}
				if test.pendingACL {
					return AppliedProjection{}, vaultkv.ErrConfigACLNotApplied
				}
				return want, nil
			}, confirm: func(ctx context.Context, installation, profile, subject string, observed AppliedProjection) error {
				confirms.Add(1)
				if checks.Load() != 2 || reads.Load() != 1 {
					t.Error("final journal confirmation did not follow the fresh candidate check")
				}
				if installation != scope.InstallationID || profile != scope.VaultProfileDigest || subject != scope.SubjectID || observed != want {
					t.Error("final journal read received mismatched revision")
				}
				if pending.Load() {
					return vaultkv.ErrUnavailable
				}
				if test.cancelAtClose {
					cancelRequest()
				}
				proofContext = ctx
				return nil
			}}
			peer := caller
			if test.foreignPeer {
				peer = "spiffe://test.example/iori/foreign-projection-reader"
			}
			key := f.roleKey
			if test.foreignSigner {
				key.Key = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
			}
			h, err := NewProtectedProjectionHandler(ProtectedProjectionHandlerConfig{InstallationID: scope.InstallationID,
				ProfileDigest: scope.VaultProfileDigest, Audience: audience, Callers: []string{peer}, SigningKey: key}, candidate, applied)
			if err != nil {
				t.Fatal(err)
			}
			var checkedDeadline bool
			if test.atDeadline {
				h.(*protectedProjectionHandler).responseNow = func() time.Time {
					checkedDeadline = true
					deadline, ok := proofContext.Deadline()
					if !ok || proofContext.Err() != nil {
						t.Error("expected the request context to still be active at the response deadline")
					}
					return deadline
				}
			}
			serve := func(w http.ResponseWriter, r *http.Request) {
				if test.cancelAtClose {
					ctx, cancel := context.WithCancel(r.Context())
					defer cancel()
					cancelRequest = cancel
					r = r.WithContext(ctx)
				}
				response := httptest.NewRecorder()
				h.ServeHTTP(response, r)
				if test.atDeadline && !checkedDeadline {
					t.Error("signed response did not reach its deadline check")
				}
				if test.name != "exact proof" && !test.wantPending && !test.foreignSigner && !test.foreignPeer {
					if response.Code != http.StatusServiceUnavailable || response.Body.Len() != 0 ||
						response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Type") != "" {
						t.Errorf("expected an empty, non-cacheable 503, got status %d, body length %d, cache control %q, content type %q",
							response.Code, response.Body.Len(), response.Header().Get("Cache-Control"), response.Header().Get("Content-Type"))
					}
				}
				maps.Copy(w.Header(), response.Header())
				w.WriteHeader(response.Code)
				_, _ = w.Write(response.Body.Bytes())
			}
			config := roleOwnerTestTLS(t, serve)
			client, err := NewProtectedProjectionOwner(scope.InstallationID, caller, scope.VaultProfileDigest, audience, f.config.RoleKey, config)
			if err != nil {
				t.Fatal(err)
			}
			read, err := client.ReadApplied(t.Context(), scope, issuerTestDigest("protected operation"))
			if test.name == "exact proof" {
				if err != nil || read != want {
					t.Fatalf("signed native ACL read-back = %+v, %v", read, err)
				}
			} else if test.wantPending {
				if err != vaultkv.ErrConfigACLNotApplied || read != (AppliedProjection{}) {
					t.Fatalf("pending Config ACL returned %+v, %v", read, err)
				}
			} else if err != vaultkv.ErrUnavailable || read != (AppliedProjection{}) {
				t.Fatalf("invalid projection returned %+v, %v", read, err)
			}
			if count := checks.Load(); count != test.wantChecks {
				t.Fatalf("candidate authority called %d times, wanted %d", count, test.wantChecks)
			}
			if reads.Load() != test.wantReads || confirms.Load() != test.wantConfirm {
				t.Fatalf("native reads and journal confirmations = %d, %d; want %d, %d",
					reads.Load(), confirms.Load(), test.wantReads, test.wantConfirm)
			}
		})
	}
}

func TestProtectedProjectionHandlerLogsOnlyHumanACLFailureReason(t *testing.T) {
	const private = "private-backend-error"
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	for _, tc := range []struct {
		name, subject, reason  string
		failACL, failCandidate bool
		stage                  string
	}{
		{name: "human ACL failure", subject: "user:usr0123456789abcdefg", reason: "policy_read_failed", failACL: true, stage: "owner_acl"},
		{name: "non-human ACL failure", subject: "service_account:fixture", failACL: true, stage: "owner_acl"},
		{name: "human candidate failure", subject: "user:usr0123456789abcdefg", failCandidate: true, stage: "owner_candidate"},
		{name: "human proof", subject: "user:usr0123456789abcdefg"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs.Reset()
			packet := roleOwnerRequest{Scope: roleOwnerScope{Purpose: vaultkv.PurposeRead, SubjectID: tc.subject, ACLPath: "private/acl/path"}}
			handler := protectedProjectionHandler{
				config: ProtectedProjectionHandlerConfig{SigningKey: SigningKey{Key: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))}},
				candidates: projectionCandidateFunc(func(_ context.Context, request ProjectionCandidateRequest) (*ProjectionCandidate, error) {
					if tc.failCandidate {
						return nil, errors.New(private)
					}
					return &ProjectionCandidate{Scope: request.Scope, ACL: ACLProfile{Path: packet.Scope.ACLPath}}, nil
				}),
				applied: projectionAppliedFuncs{
					read: func(ctx context.Context, _, _, _ string, _ ACLProfile) (AppliedProjection, error) {
						if tc.failACL {
							guardtiming.RecordOwnerACLReason(ctx, guardtiming.OwnerACLPolicyReadFailed)
							return AppliedProjection{}, errors.New(private)
						}
						return AppliedProjection{Revision: "1", Digest: issuerTestDigest("projection")}, nil
					},
					confirm: func(context.Context, string, string, string, AppliedProjection) error { return nil },
				},
			}
			proof, ok := handler.readProof(t.Context(), packet, time.Now().Add(time.Minute))
			if tc.stage == "" {
				if !ok || proof == "" || logs.Len() != 0 {
					t.Fatal("expected a signed proof without a failure log")
				}
				return
			}
			var row map[string]any
			if err := json.Unmarshal(logs.Bytes(), &row); err != nil || ok || proof != "" || row["stage"] != tc.stage {
				t.Fatalf("expected one %s failure log and no proof, got %v (error %v)", tc.stage, row, err)
			}
			reason, present := row["reason"]
			if present != (tc.reason != "") || (present && reason != tc.reason) {
				t.Fatalf("reason = %v, want %q", reason, tc.reason)
			}
			for _, value := range []string{private, tc.subject, packet.Scope.ACLPath} {
				if bytes.Contains(logs.Bytes(), []byte(value)) {
					t.Fatal("request data reached the protected failure log")
				}
			}
		})
	}
}

type projectionCandidateFunc func(context.Context, ProjectionCandidateRequest) (*ProjectionCandidate, error)

func (f projectionCandidateFunc) ReadCandidate(ctx context.Context, req ProjectionCandidateRequest) (*ProjectionCandidate, error) {
	return f(ctx, req)
}

type projectionAppliedFuncs struct {
	read    func(context.Context, string, string, string, ACLProfile) (AppliedProjection, error)
	confirm func(context.Context, string, string, string, AppliedProjection) error
}

func (f projectionAppliedFuncs) ObserveProtectedAppliedCandidate(ctx context.Context, installation, profile, subject string, authorize func() (ACLProfile, bool)) (AppliedProjection, error) {
	acl, ok := authorize()
	if !ok {
		return AppliedProjection{}, vaultkv.ErrUnavailable
	}
	return f.read(ctx, installation, profile, subject, acl)
}

func (f projectionAppliedFuncs) ConfirmAppliedCandidate(ctx context.Context, installation, profile, subject string, projection AppliedProjection) error {
	return f.confirm(ctx, installation, profile, subject, projection)
}
