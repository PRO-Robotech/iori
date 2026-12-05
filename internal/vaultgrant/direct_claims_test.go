// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"maps"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestDirectGrantVerifierRequiresExactSignedRAR(t *testing.T) {
	fixture := newGrantFixture(t)
	verifier, err := NewGrantVerifier(GrantVerifierConfig{
		Issuer: testGrantIssuer, Audience: testGrantAudience, KeyID: testGrantKID, PublicKey: &fixture.key.PublicKey,
		AuthMode: vaultkv.AuthKanameJWT,
	})
	if err != nil {
		t.Fatal(err)
	}
	directHeader := maps.Clone(fixture.header)
	directHeader["typ"] = "at+jwt"
	for _, scenario := range []struct {
		name, capability, endpoint string
		purpose                    vaultkv.Purpose
		operation                  vaultkv.Operation
		parameters                 map[string][]string
		required                   []string
	}{
		{"value", "read", "data", vaultkv.PurposeRead, vaultkv.OperationDataRead,
			map[string][]string{"version": {"1"}}, []string{"version"}},
		{"reference", "read", "subkeys", vaultkv.PurposeReference, vaultkv.OperationSubkeysRead,
			map[string][]string{"version": {"1"}}, []string{"version"}},
		{"recover", "read", "subkeys", vaultkv.PurposeRecover, vaultkv.OperationSubkeysRead,
			map[string][]string{"version": {"1"}}, []string{"version"}},
		{"write", "create", "data", vaultkv.PurposeWrite, vaultkv.OperationCASCreate,
			map[string][]string{"data": {}, "options": {}}, []string{"data", "options"}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			expected := fixture.expected
			expected.ProjectionRevision = projectionTestRevision
			expected.ProjectionDigest = issuerTestDigest("applied projection")
			expected.Purpose, expected.Operation = scenario.purpose, scenario.operation
			expected.ACL = ACLProfile{Capability: scenario.capability, Path: "kv-iori/" + scenario.endpoint + "/" + expected.VaultPath}
			var err error
			expected.ACLDigest, err = digestScopeObject(expected.ACL)
			if err != nil {
				t.Fatal(err)
			}
			claims := maps.Clone(fixture.claims)
			claims["sv"], claims["vault_op"], claims["vault_purpose"], claims["acl_digest"] = 2, scenario.operation, scenario.purpose, expected.ACLDigest
			claims["jti"] = ids.NewID("tok")
			claims["aud"] = []string{expected.VaultAudience}
			claims["projection_revision"], claims["projection_digest"] = expected.ProjectionRevision, expected.ProjectionDigest
			if scenario.purpose == vaultkv.PurposeWrite || scenario.purpose == vaultkv.PurposeRecover {
				expected.IntentID, expected.OperationID, expected.MarkerDigest = "intent", "operation", "marker-digest"
				claims["intent_id"], claims["operation_id"], claims["marker_digest"] = expected.IntentID, expected.OperationID, expected.MarkerDigest
			}
			detail := map[string]any{
				"type": "vault:path_access", "path": expected.ACL.Path, "capabilities": []string{scenario.capability},
				"allowed_parameters": scenario.parameters, "required_parameters": scenario.required,
			}
			claims["authorization_details"] = []any{detail}
			sign := func(header, claims map[string]any) string {
				return signGrantTest(t, fixture.key, canonicalGrantTestJSON(t, header), canonicalGrantTestJSON(t, claims))
			}
			valid := sign(directHeader, claims)
			if err := verifier.Verify(valid, fixture.expiry, expected, fixture.now); err != nil {
				t.Fatalf("exact direct grant: %v", err)
			}
			if err := fixture.verifier.Verify(valid, fixture.expiry, expected, fixture.now); err != ErrInvalidGrant {
				t.Fatalf("laboratory verifier accepted direct grant: %v", err)
			}
			weakened := maps.Clone(claims)
			delete(weakened, "authorization_details")
			legacyAudience := maps.Clone(claims)
			legacyAudience["aud"] = expected.VaultAudience
			otherAudience := maps.Clone(claims)
			otherAudience["aud"] = []string{expected.VaultAudience, "another-profile"}
			legacyJTI := maps.Clone(claims)
			legacyJTI["jti"] = testGrantJTI
			missingRevision := maps.Clone(claims)
			delete(missingRevision, "projection_revision")
			staleRevision := maps.Clone(claims)
			staleRevision["projection_revision"] = "70"
			foreignProjection := maps.Clone(claims)
			foreignProjection["projection_digest"] = issuerTestDigest("different projection")
			for _, test := range []struct {
				name           string
				header, claims map[string]any
			}{
				{"missing RAR", directHeader, weakened},
				{"string audience", directHeader, legacyAudience},
				{"multiple audiences", directHeader, otherAudience},
				{"login token ID", directHeader, legacyJTI},
				{"missing projection revision", directHeader, missingRevision},
				{"stale projection revision", directHeader, staleRevision},
				{"different projection digest", directHeader, foreignProjection},
				{"login type", fixture.header, claims},
				{"legacy token", fixture.header, fixture.claims},
			} {
				t.Run(test.name, func(t *testing.T) {
					if err := verifier.Verify(sign(test.header, test.claims), fixture.expiry, expected, fixture.now); err != ErrInvalidGrant {
						t.Fatalf("accepted the wrong token profile: %v", err)
					}
				})
			}
			for _, mutation := range []struct {
				field string
				value any
			}{
				{"type", "other"}, {"path", "kv-iori/*"}, {"capabilities", []string{scenario.capability, "update"}},
				{"required_parameters", nil}, {"allowed_parameters", map[string][]string{"version": {"2"}}},
				{"denied_parameters", map[string][]string{"other": {}}},
			} {
				t.Run(mutation.field, func(t *testing.T) {
					mismatch := maps.Clone(detail)
					mismatch[mutation.field] = mutation.value
					changed := maps.Clone(claims)
					changed["authorization_details"] = []any{mismatch}
					if err := verifier.Verify(sign(directHeader, changed), fixture.expiry, expected, fixture.now); err != ErrInvalidGrant {
						t.Fatalf("accepted altered RAR: %v", err)
					}
				})
			}
			extra := maps.Clone(claims)
			extra["authorization_details"] = []any{detail, detail}
			if err := verifier.Verify(sign(directHeader, extra), fixture.expiry, expected, fixture.now); err != ErrInvalidGrant {
				t.Fatalf("accepted multiple RAR entries: %v", err)
			}
		})
	}
}
