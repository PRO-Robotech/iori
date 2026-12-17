// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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
		reply := signedRoleTestReply(t, packet, scope, f.roleKey, nil, true)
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
				reply := signedRoleTestReply(t, packet, f.scope, key, tc.claims, true)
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

func TestProtectedProjectionOwnerRejectsReplayedPendingACL(t *testing.T) {
	f := newIssuerFixtureForMode(t, false, vaultkv.AuthKanameJWT)
	const audience = "iori-projection-proof"
	handler, err := NewProtectedProjectionHandler(ProtectedProjectionHandlerConfig{
		InstallationID: f.scope.InstallationID, ProfileDigest: f.scope.VaultProfileDigest,
		Audience: audience, Callers: []string{f.config.Caller}, SigningKey: f.roleKey,
	}, projectionCandidateFunc(func(context.Context, ProjectionCandidateRequest) (*ProjectionCandidate, error) {
		candidate := projectionCandidateFromScope(f.scope)
		return &candidate, nil
	}), projectionAppliedFuncs{
		read: func(context.Context, string, string, string, ACLProfile) (AppliedProjection, error) {
			return AppliedProjection{}, vaultkv.ErrConfigACLNotApplied
		},
		confirm: func(context.Context, string, string, string, AppliedProjection) error {
			t.Error("pending ACL must not confirm applied evidence")
			return vaultkv.ErrUnavailable
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var previous roleOwnerResponse
	config := roleOwnerTestTLSClient(t, f.config.Caller, func(w http.ResponseWriter, r *http.Request) {
		record := httptest.NewRecorder()
		handler.ServeHTTP(record, r)
		var response roleOwnerResponse
		if record.Code != http.StatusOK || !jwsv1.DecodeCanonical(record.Body.Bytes(), &response) {
			t.Error("owner did not return a canonical pending ACL response")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if previous.RoleJWS == "" {
			previous = response
		} else {
			if response.AttemptID == previous.AttemptID {
				t.Error("proof owner received a repeated challenge")
			}
			// Keep the live response envelope and replace only the signature and claims.
			response.RoleJWS = previous.RoleJWS
		}
		roleOwnerTestWrite(t, w, response, nil)
	})
	owner, err := NewProtectedProjectionOwner(f.scope.InstallationID, f.config.Caller, f.scope.VaultProfileDigest,
		audience, f.config.RoleKey, config)
	if err != nil {
		t.Fatal(err)
	}
	requestDigest := issuerTestDigest("exact pending protected request")
	for _, want := range []error{vaultkv.ErrConfigACLNotApplied, vaultkv.ErrUnavailable} {
		if proof, err := owner.ReadApplied(t.Context(), f.scope, requestDigest); err != want || proof != (AppliedProjection{}) {
			t.Fatalf("projection read returned %+v, %v, want %v", proof, err, want)
		}
	}
}

func TestProtectedProjectionExactMillisecondWindow(t *testing.T) {
	f := newIssuerFixtureForMode(t, false, vaultkv.AuthKanameJWT)
	const epoch = 1800000000
	for _, tc := range []struct {
		ms   int64
		want json.Number
	}{
		{0, "1800000000"}, {1, "1800000000.001"}, {10, "1800000000.01"},
		{100, "1800000000.1"}, {253, "1800000000.253"}, {999, "1800000000.999"},
	} {
		t.Run(tc.want.String(), func(t *testing.T) {
			until := time.Unix(epoch, tc.ms*int64(time.Millisecond)).UTC()
			start := until.Add(-maxWindow)
			now := until.Add(-time.Nanosecond)
			packet := roleOwnerRequest{Version: 2, InstallationID: f.scope.InstallationID,
				AttemptID: testGrantJTI, Caller: f.config.Caller, MetadataHash: issuerTestDigest("operation"),
				StartedAtMS: decimal(start.UnixMilli()), DeadlineMS: decimal(until.UnixMilli()),
				ProfileDigest: f.scope.VaultProfileDigest}
			if got, ok := projectionReadDeadline(packet, now); !ok || !got.Equal(until) || projectionNumericDate(got) != tc.want {
				t.Fatalf("projection clock: got %v/%v, wanted %v", got, ok, until)
			}
			if _, ok := projectionReadDeadline(packet, until); ok {
				t.Fatal("owner accepted a request at the deadline")
			}
			tooLong := packet
			tooLong.StartedAtMS = decimal(start.UnixMilli() - 1)
			if _, ok := projectionReadDeadline(tooLong, now); ok {
				t.Fatal("owner extended the three-second window")
			}
			reply := signedRoleTestReply(t, packet, f.scope, f.roleKey, func(c *roleClaims) {
				c.ObservedAtMS = decimal(start.Add(time.Second).UnixMilli())
				c.NotBefore, c.IssuedAt = start.Unix()+1, start.Unix()+1
			}, true)
			verify := func(raw string, mode vaultkv.AuthMode, at time.Time) bool {
				_, ok := parseRoleOwnerProof(raw, packet, f.scope, mode, start, until, at)
				return ok
			}
			if !verify(reply.RoleJWS, vaultkv.AuthProtectedOAuth, now) ||
				verify(reply.RoleJWS, vaultkv.AuthProtectedOAuth, until) ||
				verify(reply.RoleJWS, vaultkv.AuthProtectedOAuth, until.Add(time.Millisecond)) {
				t.Fatal("proof validity must end exactly at the signed deadline")
			}
			if tc.ms != 0 && verify(reply.RoleJWS, vaultkv.AuthKanameJWT, now) {
				t.Fatal("direct JWT profile accepted a fractional expiry")
			}
			var parsed protectedRoleClaims
			if _, ok := jwsv1.DecodeBounded(reply.RoleJWS, projectionType, maxEvidenceBytes, &parsed); !ok || parsed.Expiry != tc.want {
				t.Fatal("signed projection has a different NumericDate")
			}
			for _, delta := range []time.Duration{-time.Millisecond, time.Millisecond} {
				parsed.Expiry = projectionNumericDate(until.Add(delta))
				other, err := signEd25519(f.roleKey, projectionType, parsed)
				if err != nil || verify(other, vaultkv.AuthProtectedOAuth, now.Add(-2*time.Millisecond)) {
					t.Fatal("projection expiry and signed deadline must coincide")
				}
			}
		})
	}
}
