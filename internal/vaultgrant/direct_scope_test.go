// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestDeriveDirectScopeNamesAndACL(t *testing.T) {
	profile, request := scopeFixture(t)
	legacy, err := Derive(request, profile)
	if err != nil {
		t.Fatal(err)
	}
	profile.AuthMode, request.Endpoint.AuthMode = vaultkv.AuthKanameJWT, vaultkv.AuthKanameJWT
	profile.TokenTTL, profile.TokenExplicitMaxTTL = 0, 0
	direct, err := Derive(request, profile)
	if err != nil {
		t.Fatal(err)
	}
	const digest = "85a8721a4fbdb37691c37c76305f90f0efd4005a1991218528a0158a6fe810a8"
	if direct.Role != "iori-direct-r1-"+digest || direct.Policy != "iori-direct-p1-"+digest ||
		direct.RoleDigest != "sha256:"+digest || direct.RoleDigest == legacy.RoleDigest {
		t.Fatalf("unexpected direct proof scope %q, %q, %q", direct.Role, direct.Policy, direct.RoleDigest)
	}
	if direct.ACL != legacy.ACL || direct.ACLDigest != legacy.ACLDigest || !slices.Equal(direct.Authorizations, legacy.Authorizations) {
		t.Fatalf("direct access changed ACL or authorization checks: %+v", direct)
	}
	if !reflect.DeepEqual(direct.RoleProfile, RoleProfile{}) {
		t.Fatalf("direct scope projected a login role: %+v", direct.RoleProfile)
	}
}

func TestDeriveDirectScopeSeparatesPrincipalsAndEnvironment(t *testing.T) {
	profile, request := directScopeFixture(t)
	baseline, err := Derive(request, profile)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*vaultkv.GrantRequest, *Profile){
		"subject": func(r *vaultkv.GrantRequest, _ *Profile) { r.Access.Actor.SubjectID = "service_account:alice" },
		"client":  func(r *vaultkv.GrantRequest, _ *Profile) { r.Access.Actor.ClientID = "secondary" },
		"application": func(r *vaultkv.GrantRequest, _ *Profile) {
			r.Target.ApplicationID = "iap-1123456789abcdefg"
		},
		"environment": func(r *vaultkv.GrantRequest, _ *Profile) {
			r.Target.EnvironmentID = "ien-223456789abcdefgh"
		},
		"audience": func(_ *vaultkv.GrantRequest, p *Profile) { p.VaultAudience += "/secondary" },
		"profile":  func(_ *vaultkv.GrantRequest, p *Profile) { p.VaultProfileDigest = "sha256:" + strings.Repeat("c", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			modified, modifiedProfile := request, profile
			change(&modified, &modifiedProfile)
			setScopeFixturePath(t, &modified)
			got, err := Derive(modified, modifiedProfile)
			if err != nil {
				t.Fatal(err)
			}
			if got.RoleDigest == baseline.RoleDigest || got.Role == baseline.Role || got.Policy == baseline.Policy {
				t.Fatal("changed coordinates reused the same direct proof scope")
			}
		})
	}
}

func TestDeriveDirectScopeSeparatesSharedACLAndKeepsAttemptsStable(t *testing.T) {
	profile, request := directScopeFixture(t)
	request.Purpose, request.Operation = vaultkv.PurposeReference, vaultkv.OperationSubkeysRead
	request.Access.RPC = ioriv1.EnvironmentService_ValidateSpec_FullMethodName
	reference, err := Derive(request, profile)
	if err != nil {
		t.Fatal(err)
	}
	request.Purpose = vaultkv.PurposeRecover
	request.Access.RPC = ioriv1.ConfigService_Update_FullMethodName
	request.Access.IntentID, request.Access.ExpectedVersion = scopeTestOp, 4
	request.MarkerDigest = "sha256:" + strings.Repeat("a", 64)
	recover, err := Derive(request, profile)
	if err != nil {
		t.Fatal(err)
	}
	if recover.ACLDigest != reference.ACLDigest || recover.RoleDigest == reference.RoleDigest {
		t.Fatal("reference and recovery must use distinct proof scopes for the same ACL")
	}
	request.AttemptID = "190208ba-3877-448b-a182-258cbe52226f"
	request.Access.IntentID = "ior1123456789abcdefg"
	request.MarkerDigest = "sha256:" + strings.Repeat("b", 64)
	retry, err := Derive(request, profile)
	if err != nil {
		t.Fatal(err)
	}
	if retry.RoleDigest != recover.RoleDigest || retry.AttemptID != request.AttemptID || retry.IntentID != request.Access.IntentID ||
		retry.OperationID != request.Access.IntentID || retry.MarkerDigest != request.MarkerDigest {
		t.Fatal("a new attempt or intent must be bound separately from the stable direct proof scope")
	}
}

func TestDeriveScopeRejectsInvalidAuthModeProfiles(t *testing.T) {
	for _, test := range []struct {
		name              string
		profile, endpoint vaultkv.AuthMode
		ttl, maxTTL       int64
	}{
		{name: "direct endpoint with login profile", endpoint: vaultkv.AuthKanameJWT, ttl: 5, maxTTL: 5},
		{name: "login endpoint with direct profile", profile: vaultkv.AuthKanameJWT},
		{name: "unknown matching mode", profile: "unrecognized", endpoint: "unrecognized"},
		{name: "direct with token TTL", profile: vaultkv.AuthKanameJWT, endpoint: vaultkv.AuthKanameJWT, ttl: 5},
		{name: "direct with token max TTL", profile: vaultkv.AuthKanameJWT, endpoint: vaultkv.AuthKanameJWT, maxTTL: 5},
		{name: "direct with negative TTLs", profile: vaultkv.AuthKanameJWT, endpoint: vaultkv.AuthKanameJWT, ttl: -1, maxTTL: -1},
		{name: "login without token TTLs"},
	} {
		t.Run(test.name, func(t *testing.T) {
			profile, request := scopeFixture(t)
			profile.AuthMode, request.Endpoint.AuthMode = test.profile, test.endpoint
			profile.TokenTTL, profile.TokenExplicitMaxTTL = test.ttl, test.maxTTL
			if scope, err := Derive(request, profile); !errors.Is(err, ErrScope) || scope.Role != "" || scope.ACL.Path != "" {
				t.Fatalf("invalid mode produced a scope: %+v, %v", scope, err)
			}
		})
	}
}

func directScopeFixture(t *testing.T) (Profile, vaultkv.GrantRequest) {
	t.Helper()
	profile, request := scopeFixture(t)
	profile.AuthMode, request.Endpoint.AuthMode = vaultkv.AuthKanameJWT, vaultkv.AuthKanameJWT
	profile.TokenTTL, profile.TokenExplicitMaxTTL = 0, 0
	return profile, request
}
