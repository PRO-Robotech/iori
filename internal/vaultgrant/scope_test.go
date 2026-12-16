// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	scopeTestACL  = "sha256:f22d30125bfd90ec7245822d8a2606a5ce2bf9980fd244ac4a9244e481e6f83c"
	scopeTestRole = "04bcdb736b454e90b43e0f8d4583bbf507259e667a0dfecaeb3bd2453934d99f"
	scopeTestOp   = "ior0123456789abcdefg"
)

func TestDeriveVaultGrantMatchesVaultACLAndRoleGoldens(t *testing.T) {
	profile, request := scopeFixture(t)
	scope, err := Derive(request, profile)
	if err != nil {
		t.Fatal(err)
	}
	assertProjectedRole(t, profile, scope)
	const path = "acc0123456789abcdefg/prj0123456789abcdefg/ien-123456789abcdefgh/config/icf-0123456789abcdefg/5"
	wantACL := ACLProfile{Capability: "read", Path: "iori/data/" + path}
	if scope.ACL != wantACL || scope.VaultPath != path || scope.ACLDigest != scopeTestACL ||
		scope.RoleDigest != "sha256:"+scopeTestRole || scope.Role != "iori-r1-"+scopeTestRole || scope.Policy != "iori-p1-"+scopeTestRole {
		t.Fatalf("wrong canonical ACL or role: ACL %v, ACL digest %s, role digest %s", scope.ACL, scope.ACLDigest, scope.RoleDigest)
	}
	if scope.SubjectID != request.Access.Actor.SubjectID || scope.ClientID != request.Access.Actor.ClientID ||
		!scope.ActorExpiresAt.Equal(request.Access.Actor.ExpiresAt) || scope.AttemptID != request.AttemptID ||
		scope.ExpectedVersion != "0" || scope.Version != "5" || scope.RegistrationSourceVersion != "2026-11-20T01:02:03Z" ||
		scope.IntentID != "" || scope.OperationID != "" || scope.MarkerDigest != "" {
		t.Fatal("computed scope did not retain the exact published-version coordinates")
	}
	const object = "iori_config:icf-0123456789abcdefg"
	wantAuthz := []Authorization{{object, "v_readconfig"}, {object, "v_readconfigvalues"}}
	if scope.AuthzObject != object || scope.Relation != "v_readconfigvalues" || !slices.Equal(scope.Authorizations, wantAuthz) {
		t.Fatalf("Config Get omitted a required check: %v", scope.Authorizations)
	}
	wantClaims := map[string]string{
		"installation_id": "fixture", "account_id": "acc0123456789abcdefg", "project_id": "prj0123456789abcdefg",
		"application_id": "iap-0123456789abcdefg", "environment_id": "ien-123456789abcdefgh", "kind": "config",
		"resource_id": "icf-0123456789abcdefg", "version": "5", "vault_purpose": "read", "vault_op": "data_read",
		"authz_object": object, "relation": "v_readconfigvalues", "vault_path": path, "acl_digest": scopeTestACL,
	}
	role := scope.RoleProfile
	if !maps.Equal(role.BoundClaims, wantClaims) || role.BoundSubject != "" || !slices.Equal(role.BoundAudiences, []string{profile.VaultAudience}) ||
		role.RoleType != "jwt" || role.UserClaim != "sub" || role.BoundClaimsType != "string" || role.TokenType != "service" ||
		role.TokenNumUses != 1 || !role.TokenNoDefaultPolicy || role.TokenPeriod != 0 || role.TokenTTL != 5 || role.TokenExplicitMaxTTL != 5 ||
		role.ClockSkewLeeway != -1 || role.ExpirationLeeway != -1 || role.NotBeforeLeeway != -1 ||
		role.VaultProfileDigest != profile.VaultProfileDigest || role.ACLDigest != scopeTestACL {
		t.Fatal("wrong digest preimage in the strict Vault role profile")
	}
	request.Access.Actor.SubjectID = "service_account:ci"
	request.Access.Actor.ClientID = "automation"
	otherActor, err := Derive(request, profile)
	if err != nil || otherActor.Role != scope.Role || otherActor.SubjectID == scope.SubjectID || otherActor.ClientID == scope.ClientID {
		t.Fatalf("published read role did not remain scope-bound across two actors: %v", err)
	}
	request.Target.Version++
	setScopeFixturePath(t, &request)
	otherVersion, err := Derive(request, profile)
	if err != nil || otherVersion.ACLDigest == scope.ACLDigest || otherVersion.Role == scope.Role {
		t.Fatalf("published role did not change with logical version: %v", err)
	}
	request.Target.Version--
	setScopeFixturePath(t, &request)
	profile.VaultProfileDigest = "sha256:" + strings.Repeat("c", 64)
	otherProfile, err := Derive(request, profile)
	if err != nil || otherProfile.ACLDigest != scope.ACLDigest || otherProfile.Role == scope.Role {
		t.Fatalf("role did not change with the static installation profile: %v", err)
	}
}

func TestDeriveVaultGrantRoutesEveryMutationPurpose(t *testing.T) {
	for _, test := range []struct {
		rpc, action         string
		kind                vaultkv.Kind
		expected, allocated int64
	}{
		{ioriv1.SecretService_Create_FullMethodName, "create", vaultkv.KindSecret, 0, 1},
		{ioriv1.SecretService_Update_FullMethodName, "update", vaultkv.KindSecret, 5, 9},
		{ioriv1.SecretService_Delete_FullMethodName, "delete", vaultkv.KindSecret, 5, 5},
		{ioriv1.ConfigService_Create_FullMethodName, "create", vaultkv.KindConfig, 0, 1},
		{ioriv1.ConfigService_Update_FullMethodName, "update", vaultkv.KindConfig, 5, 9},
		{ioriv1.ConfigService_Delete_FullMethodName, "delete", vaultkv.KindConfig, 5, 5},
	} {
		t.Run(string(test.kind)+"/"+test.action, func(t *testing.T) {
			profile, request := scopeFixture(t)
			request.Access.RPC = test.rpc
			request.Target.Kind, request.Target.Version = test.kind, test.allocated
			if test.kind == vaultkv.KindSecret {
				request.Target.ResourceID = "ise-0123456789abcdefg"
			}
			request.Access.ExpectedVersion, request.Access.IntentID = test.expected, scopeTestOp
			request.MarkerDigest = "sha256:" + strings.Repeat("a", 64)
			if test.action == "delete" {
				request.Target.RetireOperationID = scopeTestOp
			}
			setScopeFixturePath(t, &request)
			wantObject := "iori_" + string(test.kind) + ":" + request.Target.ResourceID
			if test.action == "create" {
				wantObject = "iori_environment:" + request.Target.EnvironmentID
			}
			wantRelation := "v_" + test.action + string(test.kind)
			var previous Scope
			for _, phase := range []struct {
				purpose              vaultkv.Purpose
				operation            vaultkv.Operation
				capability, endpoint string
			}{
				{vaultkv.PurposeWrite, vaultkv.OperationCASCreate, "create", "data"},
				{vaultkv.PurposeRecover, vaultkv.OperationSubkeysRead, "read", "subkeys"},
			} {
				request.Purpose, request.Operation = phase.purpose, phase.operation
				scope, err := Derive(request, profile)
				if err != nil {
					t.Fatalf("%s: %v", phase.purpose, err)
				}
				assertProjectedRole(t, profile, scope)
				wantPath := profile.KVMount + "/" + phase.endpoint + "/" + request.Path
				if scope.AuthzObject != wantObject || scope.Relation != wantRelation ||
					!slices.Equal(scope.Authorizations, []Authorization{{wantObject, wantRelation}}) ||
					scope.ACL != (ACLProfile{Capability: phase.capability, Path: wantPath}) ||
					scope.Purpose != phase.purpose || scope.Operation != phase.operation || scope.IntentID != scopeTestOp ||
					scope.OperationID != scopeTestOp || scope.MarkerDigest != request.MarkerDigest ||
					scope.RoleProfile.BoundSubject != request.Access.Actor.SubjectID ||
					scope.RoleProfile.BoundClaims["client_id"] != request.Access.Actor.ClientID || scope.RoleProfile.BoundClaims["intent_id"] != scopeTestOp ||
					len(scope.RoleProfile.BoundClaims) != 16 || scope.Role == previous.Role || scope.ACLDigest == previous.ACLDigest {
					t.Fatalf("%s used the wrong resource, ACL or claim scope", phase.purpose)
				}
				if test.action == "delete" && !strings.HasSuffix(scope.VaultPath, "/retire/5/"+scopeTestOp) {
					t.Fatalf("delete did not retain the reserved marker path: %s", scope.VaultPath)
				}
				previous = scope
			}
		})
	}
}

func TestDeriveVaultGrantSeparatesReferenceFromValues(t *testing.T) {
	profile, request := scopeFixture(t)
	read, err := Derive(request, profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, rpc := range []string{ioriv1.EnvironmentService_ValidateSpec_FullMethodName, ioriv1.EnvironmentService_ReplaceSpec_FullMethodName} {
		request.Access.RPC = rpc
		request.Purpose, request.Operation = vaultkv.PurposeReference, vaultkv.OperationSubkeysRead
		scope, err := Derive(request, profile)
		if err != nil {
			t.Fatal(err)
		}
		assertProjectedRole(t, profile, scope)
		wantAuth := []Authorization{{"iori_environment:" + request.Target.EnvironmentID, "v_writespec"}, {read.AuthzObject, "v_useconfig"}}
		if scope.ACL.Path != "iori/subkeys/"+request.Path || scope.ACL.Capability != "read" ||
			scope.ACLDigest == read.ACLDigest || scope.Role == read.Role || scope.Relation != "v_useconfig" ||
			scope.AuthzObject != read.AuthzObject || !slices.Equal(scope.Authorizations, wantAuth) ||
			scope.RoleProfile.BoundSubject != "" || len(scope.RoleProfile.BoundClaims) != 14 {
			t.Fatal("reference scope did not isolate subkeys and the two exact permission checks")
		}
	}
	request.Access.RPC = ioriv1.SecretService_ReadValue_FullMethodName
	request.Target.Kind, request.Target.ResourceID = vaultkv.KindSecret, "ise-0123456789abcdefg"
	request.Purpose, request.Operation = vaultkv.PurposeRead, vaultkv.OperationDataRead
	setScopeFixturePath(t, &request)
	secret, err := Derive(request, profile)
	if err != nil || secret.Relation != "v_readsecretvalue" || len(secret.Authorizations) != 1 {
		t.Fatalf("Secret ReadValue omitted its exact value right: %v", err)
	}
	assertProjectedRole(t, profile, secret)
	for _, rpc := range []string{ioriv1.EnvironmentService_ValidateSpec_FullMethodName, ioriv1.EnvironmentService_ReplaceSpec_FullMethodName} {
		request.Access.RPC = rpc
		request.Purpose, request.Operation = vaultkv.PurposeReference, vaultkv.OperationSubkeysRead
		scope, err := Derive(request, profile)
		if err != nil {
			t.Fatal(err)
		}
		assertProjectedRole(t, profile, scope)
	}
}

func TestDeriveVaultGrantRejectsBroaderOrMalformedScope(t *testing.T) {
	for name, change := range map[string]func(*vaultkv.GrantRequest, *Profile){
		"wrong RPC": func(r *vaultkv.GrantRequest, _ *Profile) { r.Access.RPC = ioriv1.ConfigService_List_FullMethodName },
		"wrong kind RPC": func(r *vaultkv.GrantRequest, _ *Profile) {
			r.Access.RPC = ioriv1.SecretService_ReadValue_FullMethodName
		},
		"wrong operation":    func(r *vaultkv.GrantRequest, _ *Profile) { r.Operation = vaultkv.OperationSubkeysRead },
		"wrong purpose":      func(r *vaultkv.GrantRequest, _ *Profile) { r.Purpose = vaultkv.PurposeRecover },
		"database":           func(r *vaultkv.GrantRequest, _ *Profile) { r.Target.Kind = "database" },
		"invalid target ID":  func(r *vaultkv.GrantRequest, _ *Profile) { r.Target.ApplicationID = "foreign" },
		"zero version":       func(r *vaultkv.GrantRequest, _ *Profile) { r.Target.Version = 0 },
		"path substitution":  func(r *vaultkv.GrantRequest, _ *Profile) { r.Path += "/other" },
		"origin path":        func(r *vaultkv.GrantRequest, _ *Profile) { r.Path = "/v1/" + r.Path },
		"published marker":   func(r *vaultkv.GrantRequest, _ *Profile) { r.MarkerDigest = "sha256:" + strings.Repeat("a", 64) },
		"published intent":   func(r *vaultkv.GrantRequest, _ *Profile) { r.Access.IntentID = scopeTestOp },
		"published expected": func(r *vaultkv.GrantRequest, _ *Profile) { r.Access.ExpectedVersion = 1 },
		"upper UUID": func(r *vaultkv.GrantRequest, _ *Profile) {
			r.AttemptID = strings.ToUpper(r.AttemptID)
		},
		"invalid actor":     func(r *vaultkv.GrantRequest, _ *Profile) { r.Access.Actor.SubjectID = "untrusted:subject" },
		"invalid client":    func(r *vaultkv.GrantRequest, _ *Profile) { r.Access.Actor.ClientID = "client/other" },
		"expired zero date": func(r *vaultkv.GrantRequest, _ *Profile) { r.Access.Actor.ExpiresAt = time.Time{} },
		"sub-microsecond registration": func(r *vaultkv.GrantRequest, _ *Profile) {
			r.Access.RegistrationSourceVersion = r.Access.RegistrationSourceVersion.Add(time.Nanosecond)
		},
		"untrusted mount":    func(_ *vaultkv.GrantRequest, p *Profile) { p.KVMount = "auth/other" },
		"mount traversal":    func(_ *vaultkv.GrantRequest, p *Profile) { p.KVMount = "iori/../other" },
		"no audience":        func(_ *vaultkv.GrantRequest, p *Profile) { p.VaultAudience = "" },
		"unknown digest":     func(_ *vaultkv.GrantRequest, p *Profile) { p.VaultProfileDigest = "sha256:none" },
		"default TTL":        func(_ *vaultkv.GrantRequest, p *Profile) { p.TokenTTL = 0 },
		"inverted TTL":       func(_ *vaultkv.GrantRequest, p *Profile) { p.TokenExplicitMaxTTL = 4 },
		"unbounded role TTL": func(_ *vaultkv.GrantRequest, p *Profile) { p.TokenExplicitMaxTTL = 3600 },
	} {
		t.Run(name, func(t *testing.T) {
			profile, request := scopeFixture(t)
			change(&request, &profile)
			if scope, err := Derive(request, profile); !errors.Is(err, ErrScope) || scope.Role != "" || scope.ACL.Path != "" {
				t.Fatalf("invalid scope produced role or ACL: %v", err)
			}
		})
	}
}

func TestDeriveVaultGrantRejectsWrongMutationCoordinates(t *testing.T) {
	for name, change := range map[string]func(*vaultkv.GrantRequest){
		"missing marker":      func(r *vaultkv.GrantRequest) { r.MarkerDigest = "" },
		"noncanonical marker": func(r *vaultkv.GrantRequest) { r.MarkerDigest = strings.ToUpper(r.MarkerDigest) },
		"different retire id": func(r *vaultkv.GrantRequest) { r.Target.RetireOperationID = "ior1123456789abcdefg" },
		"missing retire id":   func(r *vaultkv.GrantRequest) { r.Target.RetireOperationID = "" },
		"wrong delete version": func(r *vaultkv.GrantRequest) {
			r.Target.Version++
		},
		"retire on Update": func(r *vaultkv.GrantRequest) {
			r.Access.RPC = ioriv1.ConfigService_Update_FullMethodName
			r.Target.Version++
		},
		"non-increasing update": func(r *vaultkv.GrantRequest) {
			r.Access.RPC = ioriv1.ConfigService_Update_FullMethodName
			r.Target.RetireOperationID = ""
		},
		"wrong Create version": func(r *vaultkv.GrantRequest) {
			r.Access.RPC = ioriv1.ConfigService_Create_FullMethodName
			r.Access.ExpectedVersion, r.Target.RetireOperationID = 0, ""
		},
	} {
		t.Run(name, func(t *testing.T) {
			profile, request := scopeFixture(t)
			request.Access.RPC = ioriv1.ConfigService_Delete_FullMethodName
			request.Access.IntentID, request.Access.ExpectedVersion = scopeTestOp, 5
			request.Target.RetireOperationID = scopeTestOp
			request.MarkerDigest = "sha256:" + strings.Repeat("a", 64)
			request.Purpose, request.Operation = vaultkv.PurposeRecover, vaultkv.OperationSubkeysRead
			change(&request)
			setScopeFixturePath(t, &request)
			if _, err := Derive(request, profile); !errors.Is(err, ErrScope) {
				t.Fatalf("wrong reserved coordinates were accepted: %v", err)
			}
		})
	}
}

func scopeFixture(t *testing.T) (Profile, vaultkv.GrantRequest) {
	t.Helper()
	profile := Profile{
		InstallationID: "fixture", KVMount: "iori", VaultAudience: "https://vault.example/grant",
		VaultProfileDigest: "sha256:" + strings.Repeat("b", 64), TokenTTL: 5, TokenExplicitMaxTTL: 5,
	}
	request := vaultkv.GrantRequest{
		Access: vaultkv.Access{
			Actor: access.Actor{SubjectID: "user:alice", ClientID: "portal", ExpiresAt: time.Unix(1800000000, 0).UTC()},
			RPC:   ioriv1.ConfigService_Get_FullMethodName, RegistrationSourceVersion: time.Date(2026, 11, 20, 1, 2, 3, 0, time.UTC),
		},
		Target: vaultkv.Target{
			AccountID: "acc0123456789abcdefg", ProjectID: "prj0123456789abcdefg",
			ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-123456789abcdefgh",
			Kind: vaultkv.KindConfig, ResourceID: "icf-0123456789abcdefg", Version: 5,
		},
		AttemptID: "190208ba-3877-448b-a182-258cbe52226e", Purpose: vaultkv.PurposeRead, Operation: vaultkv.OperationDataRead,
	}
	setScopeFixturePath(t, &request)
	return profile, request
}

func setScopeFixturePath(t *testing.T, request *vaultkv.GrantRequest) {
	t.Helper()
	var client vaultkv.Client
	path, err := client.Path(request.Target)
	if err != nil {
		t.Fatal(err)
	}
	request.Path = path
}
