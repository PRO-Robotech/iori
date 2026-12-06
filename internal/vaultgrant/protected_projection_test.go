// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/ed25519"
	"io"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestProtectedProjectionOwnerChallengesExactScopeEachTime(t *testing.T) {
	f := newIssuerFixtureForMode(t, false, vaultkv.AuthKanameJWT)
	scope := f.scope
	scope.ActorExpiresAt = time.Now().UTC().Add(10 * time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
	defer cancel()
	parentDeadline, _ := ctx.Deadline()
	requestDigest := issuerTestDigest("exact protected request")
	var mutex sync.Mutex
	var priorChallenge, priorProof string
	var calls int
	config := roleOwnerTestTLS(t, func(w http.ResponseWriter, r *http.Request) {
		var packet roleOwnerRequest
		raw, err := io.ReadAll(r.Body)
		if err != nil || !jwsv1.DecodeCanonical(raw, &packet) ||
			r.Method != http.MethodPost || r.URL.RequestURI() != projectionOwnerPath ||
			r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			t.Error("projection owner received a malformed mTLS request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		wantScope, ok := projectRoleOwnerScope(scope)
		wantScope.SubjectID, wantScope.ClientID = scope.SubjectID, scope.ClientID
		wantScope.ACLPath, wantScope.ACLDigest, wantScope.ScopeDigest = scope.ACL.Path, scope.ACLDigest, scope.RoleDigest
		if !ok || packet.Version != 2 || packet.Scope != wantScope || packet.MetadataHash != requestDigest ||
			packet.InstallationID != scope.InstallationID || packet.ProfileDigest != scope.VaultProfileDigest ||
			packet.Caller != f.config.Caller || !jwsv1.ValidJTI(packet.AttemptID) || packet.AttemptID == scope.AttemptID {
			t.Error("projection request lost the exact scope or fresh challenge")
		}
		started, startErr := strconv.ParseInt(packet.StartedAtMS, 10, 64)
		deadline, deadlineErr := strconv.ParseInt(packet.DeadlineMS, 10, 64)
		if startErr != nil || deadlineErr != nil || deadline <= started || deadline-started > maxWindow.Milliseconds() ||
			deadline != parentDeadline.UnixMilli() {
			t.Error("projection request used an invalid proof window")
		}
		reply := roleOwnerTestReply(t, packet, scope, f.roleKey, nil)
		mutex.Lock()
		calls++
		if priorChallenge == packet.AttemptID {
			t.Error("projection read replayed its challenge")
		}
		priorChallenge = packet.AttemptID
		if priorProof == "" {
			priorProof = reply.RoleJWS
		} else {
			// The outer echo matches the current request. Its signed proof is old.
			reply.RoleJWS = priorProof
		}
		mutex.Unlock()
		roleOwnerTestWrite(t, w, reply, nil)
	})
	owner, err := NewProtectedProjectionOwner(scope.InstallationID, f.config.Caller, scope.VaultProfileDigest,
		"kaname-role-test", f.config.RoleKey, config)
	if err != nil {
		t.Fatal(err)
	}
	want := AppliedProjection{Revision: projectionTestRevision, Digest: issuerTestDigest("applied projection")}
	if projection, err := owner.ReadApplied(ctx, scope, requestDigest); err != nil || projection != want {
		t.Fatalf("exact projection unavailable: %+v, %v", projection, err)
	}
	if projection, err := owner.ReadApplied(ctx, scope, requestDigest); err != vaultkv.ErrUnavailable ||
		projection != (AppliedProjection{}) {
		t.Fatalf("old signed proof passed a fresh challenge: %+v, %v", projection, err)
	}
	mutex.Lock()
	defer mutex.Unlock()
	if calls != 2 {
		t.Fatalf("projection owner saw %d challenges, want 2", calls)
	}
}

func TestProtectedProjectionOwnerRejectsUntrustedProof(t *testing.T) {
	f := newIssuerFixtureForMode(t, false, vaultkv.AuthKanameJWT)
	for _, tc := range []struct {
		name   string
		key    func(SigningKey) SigningKey
		claims func(*roleClaims)
	}{
		{name: "wrong signature", key: func(key SigningKey) SigningKey {
			key.Key = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
			return key
		}},
		{name: "wrong key ID", key: func(key SigningKey) SigningKey {
			key.KeyID = "foreign-key-id"
			return key
		}},
		{name: "wrong issuer", claims: func(claims *roleClaims) { claims.Issuer = "foreign-issuer" }},
		{name: "wrong audience", claims: func(claims *roleClaims) { claims.Audience = "foreign-audience" }},
		{name: "stale observation", claims: func(claims *roleClaims) {
			started, _ := strconv.ParseInt(claims.StartedAtMS, 10, 64)
			claims.ObservedAtMS = decimal(started - 1)
		}},
		{name: "wrong request digest", claims: func(claims *roleClaims) {
			claims.MetadataHash = issuerTestDigest("another protected request")
		}},
		{name: "invalid applied revision", claims: func(claims *roleClaims) { claims.ProjectionRevision = "01" }},
		{name: "invalid applied digest", claims: func(claims *roleClaims) { claims.ProjectionDigest = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := roleOwnerTestTLS(t, func(w http.ResponseWriter, r *http.Request) {
				var packet roleOwnerRequest
				raw, err := io.ReadAll(r.Body)
				if err != nil || !jwsv1.DecodeCanonical(raw, &packet) || packet.Version != 2 {
					t.Error("invalid projection proof fixture request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				key := f.roleKey
				if tc.key != nil {
					key = tc.key(key)
				}
				reply := roleOwnerTestReply(t, packet, f.scope, key, tc.claims)
				roleOwnerTestWrite(t, w, reply, nil)
			})
			owner, err := NewProtectedProjectionOwner(f.scope.InstallationID, f.config.Caller, f.scope.VaultProfileDigest,
				"kaname-role-test", f.config.RoleKey, config)
			if err != nil {
				t.Fatal(err)
			}
			projection, err := owner.ReadApplied(t.Context(), f.scope, issuerTestDigest("exact protected request"))
			if err != vaultkv.ErrUnavailable || projection != (AppliedProjection{}) {
				t.Fatalf("untrusted proof returned an applied projection: %+v, %v", projection, err)
			}
		})
	}
}
