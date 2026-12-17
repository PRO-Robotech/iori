// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestProtectedProjectionHandlerChecksAuthorityAndReadBackOverMTLS(t *testing.T) {
	f := newIssuerFixtureForMode(t, false, vaultkv.AuthKanameJWT)
	scope := f.scope
	const caller = "spiffe://test.example/iori/role-reader"
	const audience = "iori-projection-proof"
	for _, test := range []struct {
		name        string
		authority   string
		unconfirmed bool
		pending     bool
		foreignPeer bool
		atDeadline  bool
		wantChecks  int32
	}{
		{name: "exact proof", wantChecks: 2},
		{name: "signed response at deadline", atDeadline: true, wantChecks: 2},
		{name: "revoked during read-back", authority: "revoked", wantChecks: 2},
		{name: "mismatched source", authority: "mismatch", wantChecks: 1},
		{name: "unconfirmed ACL", unconfirmed: true, wantChecks: 1},
		{name: "ACL became pending during final IAM check", pending: true, wantChecks: 2},
		{name: "foreign peer", foreignPeer: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var checks atomic.Int32
			var pending atomic.Bool
			var proofContext context.Context
			candidate := projectionCandidateFunc(func(_ context.Context, request ProjectionCandidateRequest) (*ProjectionCandidate, error) {
				count := checks.Add(1)
				if test.authority == "revoked" && count == 2 {
					return nil, nil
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
				return result, nil
			})
			want := AppliedProjection{Revision: "14", Digest: issuerTestDigest("current native projection")}
			applied := projectionAppliedFuncs{read: func(_ context.Context, installation, profile, subject string, acl ACLProfile) (AppliedProjection, error) {
				if installation != scope.InstallationID || profile != scope.VaultProfileDigest || subject != scope.SubjectID || acl != scope.ACL {
					t.Error("native proof received mismatched canonical ACL")
				}
				if test.unconfirmed {
					return AppliedProjection{}, vaultkv.ErrUnavailable
				}
				return want, nil
			}, confirm: func(ctx context.Context, installation, profile, subject string, observed AppliedProjection) error {
				if installation != scope.InstallationID || profile != scope.VaultProfileDigest || subject != scope.SubjectID || observed != want {
					t.Error("final journal read received mismatched revision")
				}
				if pending.Load() {
					return vaultkv.ErrUnavailable
				}
				proofContext = ctx
				return nil
			}}
			peer := caller
			if test.foreignPeer {
				peer = "spiffe://test.example/iori/foreign-projection-reader"
			}
			h, err := NewProtectedProjectionHandler(ProtectedProjectionHandlerConfig{InstallationID: scope.InstallationID,
				ProfileDigest: scope.VaultProfileDigest, Audience: audience, Callers: []string{peer}, SigningKey: f.roleKey}, candidate, applied)
			if err != nil {
				t.Fatal(err)
			}
			serve := h.ServeHTTP
			if test.atDeadline {
				var checkedDeadline bool
				h.(*protectedProjectionHandler).responseNow = func() time.Time {
					checkedDeadline = true
					deadline, ok := proofContext.Deadline()
					if !ok || proofContext.Err() != nil {
						t.Error("expected the request context to still be active at the response deadline")
					}
					return deadline
				}
				serve = func(w http.ResponseWriter, r *http.Request) {
					response := httptest.NewRecorder()
					h.ServeHTTP(response, r)
					if !checkedDeadline {
						t.Error("signed response did not reach its deadline check")
					}
					if response.Code != http.StatusServiceUnavailable || response.Body.Len() != 0 ||
						response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Type") != "" {
						t.Errorf("expected an empty, non-cacheable 503 at the deadline, got status %d, body length %d, cache control %q, content type %q",
							response.Code, response.Body.Len(), response.Header().Get("Cache-Control"), response.Header().Get("Content-Type"))
					}
					maps.Copy(w.Header(), response.Header())
					w.WriteHeader(response.Code)
					_, _ = w.Write(response.Body.Bytes())
				}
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
			} else if err != vaultkv.ErrUnavailable || read != (AppliedProjection{}) {
				t.Fatalf("invalid projection returned %+v, %v", read, err)
			}
			if count := checks.Load(); count != test.wantChecks {
				t.Fatalf("candidate authority called %d times, wanted %d", count, test.wantChecks)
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

func (f projectionAppliedFuncs) ReadAppliedCandidate(ctx context.Context, installation, profile, subject string, acl ACLProfile) (AppliedProjection, error) {
	return f.read(ctx, installation, profile, subject, acl)
}

func (f projectionAppliedFuncs) ConfirmAppliedCandidate(ctx context.Context, installation, profile, subject string, projection AppliedProjection) error {
	return f.confirm(ctx, installation, profile, subject, projection)
}
