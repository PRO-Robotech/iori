// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package vaultgrant выводит и проверяет точный пользовательский допуск Vault.
package vaultgrant

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var (
	ErrScope           = errors.New("invalid Vault grant scope")
	scopeDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	scopeMountSegment  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// Profile содержит утверждённые координаты установки, режим и пределы роли в секундах.
type Profile struct {
	InstallationID, KVMount, VaultProfileDigest, VaultAudience string
	TokenTTL, TokenExplicitMaxTTL                              int64
	AuthMode                                                   vaultkv.AuthMode
}

// Authorization задаёт точное отношение, которое проверяет Kaname.
type Authorization struct {
	Object, Relation string
}

// ACLProfile описывает единственное литеральное правило для операции KV v2.
type ACLProfile struct {
	Capability string `json:"capability"`
	Path       string `json:"path"`
}

// RoleProfile задаёт закрытый предобраз отпечатка роли Vault.
type RoleProfile struct {
	VaultProfileDigest   string            `json:"vault_profile_digest"`
	ACLDigest            string            `json:"acl_digest"`
	BoundClaims          map[string]string `json:"bound_claims"`
	BoundSubject         string            `json:"bound_subject"`
	RoleType             string            `json:"role_type"`
	UserClaim            string            `json:"user_claim"`
	BoundAudiences       []string          `json:"bound_audiences"`
	BoundClaimsType      string            `json:"bound_claims_type"`
	TokenType            string            `json:"token_type"`
	TokenNumUses         int64             `json:"token_num_uses"`
	TokenNoDefaultPolicy bool              `json:"token_no_default_policy"`
	TokenPeriod          int64             `json:"token_period"`
	TokenTTL             int64             `json:"token_ttl"`
	TokenExplicitMaxTTL  int64             `json:"token_explicit_max_ttl"`
	ClockSkewLeeway      int64             `json:"clock_skew_leeway"`
	ExpirationLeeway     int64             `json:"expiration_leeway"`
	NotBeforeLeeway      int64             `json:"not_before_leeway"`
}

// Scope фиксирует вычисленные координаты допуска и профиль роли для JWT login.
type Scope struct {
	InstallationID, SubjectID, ClientID, AttemptID, RPC, AuthzObject, Relation string
	AccountID, ProjectID, ApplicationID, EnvironmentID, Kind, ResourceID       string
	RegistrationSourceVersion, ExpectedVersion, Version                        string
	IntentID, OperationID, MarkerDigest                                        string
	VaultPath, ACLDigest, Role, Policy, RoleDigest, VaultProfileDigest         string
	VaultAudience                                                              string
	Purpose                                                                    vaultkv.Purpose
	Operation                                                                  vaultkv.Operation
	ActorExpiresAt                                                             time.Time
	ACL                                                                        ACLProfile
	RoleProfile                                                                RoleProfile
	Authorizations                                                             []Authorization
}

// Derive сверяет исходный запрос с матрицей операций и выводит область v1.
func Derive(req vaultkv.GrantRequest, profile Profile) (Scope, error) {
	if !validScopeInstant(req.Access.Actor.ExpiresAt) {
		return Scope{}, ErrScope
	}
	return deriveScope(req, profile)
}

// deriveScope computes the stable scope also used by the private projection
// authority, which does not process the original OAuth session.
func deriveScope(req vaultkv.GrantRequest, profile Profile) (Scope, error) {
	if req.Endpoint.AuthMode != profile.AuthMode || !validScopeProfile(profile) ||
		!jwsv1.ValidJTI(req.AttemptID) || !validScopeIdentity(req.Access.Actor.SubjectID, req.Access.Actor.ClientID) ||
		!registrationversion.Valid(req.Access.RegistrationSourceVersion) {
		return Scope{}, ErrScope
	}
	var kv vaultkv.Client
	vaultPath, err := kv.Path(req.Target)
	if err != nil || req.Path != vaultPath {
		return Scope{}, ErrScope
	}
	acl, ok := scopeACL(req, profile.KVMount, vaultPath)
	if !ok {
		return Scope{}, ErrScope
	}
	authorizations, ok := scopeAuthorizations(req)
	if !ok {
		return Scope{}, ErrScope
	}
	primary := authorizations[len(authorizations)-1]
	scope := Scope{
		InstallationID: profile.InstallationID, SubjectID: req.Access.Actor.SubjectID, ClientID: req.Access.Actor.ClientID,
		AttemptID: req.AttemptID, ActorExpiresAt: req.Access.Actor.ExpiresAt.UTC(), RPC: req.Access.RPC,
		AuthzObject: primary.Object, Relation: primary.Relation, Authorizations: authorizations,
		AccountID: req.Target.AccountID, ProjectID: req.Target.ProjectID, ApplicationID: req.Target.ApplicationID,
		EnvironmentID: req.Target.EnvironmentID, Kind: string(req.Target.Kind), ResourceID: req.Target.ResourceID,
		RegistrationSourceVersion: registrationversion.Format(req.Access.RegistrationSourceVersion),
		ExpectedVersion:           strconv.FormatInt(req.Access.ExpectedVersion, 10), Version: strconv.FormatInt(req.Target.Version, 10),
		Purpose: req.Purpose, Operation: req.Operation, VaultPath: vaultPath, ACL: acl,
		VaultProfileDigest: profile.VaultProfileDigest, VaultAudience: profile.VaultAudience,
	}
	if isScopeMutation(req.Purpose) {
		scope.IntentID, scope.OperationID, scope.MarkerDigest = req.Access.IntentID, req.Access.IntentID, req.MarkerDigest
	}
	if profile.AuthMode == vaultkv.AuthKanameJWT || profile.AuthMode == vaultkv.AuthProtectedOAuth {
		return completeDirectScope(scope)
	}
	return completeRoleScope(scope, profile)
}

func completeRoleScope(scope Scope, profile Profile) (Scope, error) {
	if profile.AuthMode != "" {
		return Scope{}, ErrScope
	}
	var err error
	scope.ACLDigest, err = digestScopeObject(scope.ACL)
	if err != nil {
		return Scope{}, ErrScope
	}
	scope.RoleProfile = deriveScopeRole(scope, profile)
	scope.RoleDigest, err = digestScopeObject(scope.RoleProfile)
	if err != nil {
		return Scope{}, ErrScope
	}
	digest := strings.TrimPrefix(scope.RoleDigest, "sha256:")
	scope.Role, scope.Policy = "iori-r1-"+digest, "iori-p1-"+digest
	return scope, nil
}

func completeDirectScope(scope Scope) (Scope, error) {
	var err error
	scope.ACLDigest, err = digestScopeObject(scope.ACL)
	if err != nil {
		return Scope{}, ErrScope
	}
	// The projection owner uses the same ACL scope for both direct profiles.
	// The separate request evidence binds the attempt and intent.
	scope.RoleDigest, err = digestScopeObject(map[string]string{
		"auth_mode": string(vaultkv.AuthKanameJWT), "vault_profile_digest": scope.VaultProfileDigest,
		"vault_audience": scope.VaultAudience, "acl_digest": scope.ACLDigest,
		"subject_id": scope.SubjectID, "client_id": scope.ClientID, "installation_id": scope.InstallationID,
		"account_id": scope.AccountID, "project_id": scope.ProjectID,
		"application_id": scope.ApplicationID, "environment_id": scope.EnvironmentID,
		"vault_purpose": string(scope.Purpose), "vault_op": string(scope.Operation),
	})
	if err != nil {
		return Scope{}, ErrScope
	}
	digest := strings.TrimPrefix(scope.RoleDigest, "sha256:")
	scope.Role, scope.Policy = "iori-direct-r1-"+digest, "iori-direct-p1-"+digest
	return scope, nil
}

func validScopeProfile(profile Profile) bool {
	switch profile.AuthMode {
	case "":
		if profile.TokenTTL <= 0 || profile.TokenTTL > profile.TokenExplicitMaxTTL || profile.TokenExplicitMaxTTL > vaultkv.MaxTokenTTLSeconds {
			return false
		}
	case vaultkv.AuthKanameJWT, vaultkv.AuthProtectedOAuth:
		if profile.TokenTTL != 0 || profile.TokenExplicitMaxTTL != 0 {
			return false
		}
	default:
		return false
	}
	if !jwsv1.ValidID(profile.InstallationID) || !scopeDigestPattern.MatchString(profile.VaultProfileDigest) ||
		profile.VaultAudience == "" || len(profile.VaultAudience) > 2048 || !utf8.ValidString(profile.VaultAudience) ||
		strings.IndexFunc(profile.VaultAudience, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 ||
		len(profile.KVMount) > 255 {
		return false
	}
	first, _, _ := strings.Cut(profile.KVMount, "/")
	if first == "auth" || first == "sys" {
		return false
	}
	for segment := range strings.SplitSeq(profile.KVMount, "/") {
		if !scopeMountSegment.MatchString(segment) || strings.HasSuffix(segment, ".") {
			return false
		}
	}
	return true
}

func validScopeIdentity(subject, client string) bool {
	principal, id, ok := strings.Cut(subject, ":")
	return ok && (principal == "user" || principal == "service_account") && jwsv1.ValidID(id) &&
		jwsv1.ValidID(client)
}

func validScopeInstant(value time.Time) bool {
	return !value.IsZero() && value.Nanosecond() == 0 && value.UTC().Year() > 0 && value.UTC().Year() <= 9999
}

func scopeACL(req vaultkv.GrantRequest, mount, vaultPath string) (ACLProfile, bool) {
	operation := scopeOperation(req.Purpose)
	if operation == "" || req.Operation != operation {
		return ACLProfile{}, false
	}
	capability, endpoint := "read", "data"
	switch operation {
	case vaultkv.OperationCASCreate:
		capability = "create"
	case vaultkv.OperationSubkeysRead:
		endpoint = "subkeys"
	}
	return ACLProfile{Capability: capability, Path: mount + "/" + endpoint + "/" + vaultPath}, true
}

func scopeOperation(purpose vaultkv.Purpose) vaultkv.Operation {
	switch purpose {
	case vaultkv.PurposeWrite:
		return vaultkv.OperationCASCreate
	case vaultkv.PurposeRecover, vaultkv.PurposeReference:
		return vaultkv.OperationSubkeysRead
	case vaultkv.PurposeRead:
		return vaultkv.OperationDataRead
	default:
		return ""
	}
}

func isScopeMutation(purpose vaultkv.Purpose) bool {
	return purpose == vaultkv.PurposeWrite || purpose == vaultkv.PurposeRecover
}

func scopeAuthorizations(req vaultkv.GrantRequest) ([]Authorization, bool) {
	item := "iori_" + string(req.Target.Kind) + ":" + req.Target.ResourceID
	environment := "iori_environment:" + req.Target.EnvironmentID
	if isScopeMutation(req.Purpose) {
		primary, ok := scopeMutationAuthorization(req, item, environment)
		if !ok {
			return nil, false
		}
		return []Authorization{primary}, true
	}
	if req.Access.IntentID != "" || req.MarkerDigest != "" || req.Access.ExpectedVersion != 0 || req.Target.RetireOperationID != "" {
		return nil, false
	}
	switch req.Purpose {
	case vaultkv.PurposeRead:
		switch {
		case req.Access.RPC == ioriv1.SecretService_ReadValue_FullMethodName && req.Target.Kind == vaultkv.KindSecret:
			return []Authorization{{item, "v_readsecretvalue"}}, true
		case req.Access.RPC == ioriv1.ConfigService_Get_FullMethodName && req.Target.Kind == vaultkv.KindConfig:
			return []Authorization{{item, "v_readconfig"}, {item, "v_readconfigvalues"}}, true
		}
	case vaultkv.PurposeReference:
		if req.Access.RPC == ioriv1.EnvironmentService_ValidateSpec_FullMethodName || req.Access.RPC == ioriv1.EnvironmentService_ReplaceSpec_FullMethodName {
			return []Authorization{{environment, "v_writespec"}, {item, "v_use" + string(req.Target.Kind)}}, true
		}
	}
	return nil, false
}

type scopeMutation struct {
	Kind   vaultkv.Kind
	Action string
}

var scopeMutations = map[string]scopeMutation{
	ioriv1.SecretService_Create_FullMethodName: {vaultkv.KindSecret, "create"},
	ioriv1.SecretService_Update_FullMethodName: {vaultkv.KindSecret, "update"},
	ioriv1.SecretService_Delete_FullMethodName: {vaultkv.KindSecret, "delete"},
	ioriv1.ConfigService_Create_FullMethodName: {vaultkv.KindConfig, "create"},
	ioriv1.ConfigService_Update_FullMethodName: {vaultkv.KindConfig, "update"},
	ioriv1.ConfigService_Delete_FullMethodName: {vaultkv.KindConfig, "delete"},
}

func scopeMutationAuthorization(req vaultkv.GrantRequest, item, environment string) (Authorization, bool) {
	mutation, found := scopeMutations[req.Access.RPC]
	if !found || mutation.Kind != req.Target.Kind || !ids.IsValid(req.Access.IntentID, "ior") || !scopeDigestPattern.MatchString(req.MarkerDigest) {
		return Authorization{}, false
	}
	expected, version := req.Access.ExpectedVersion, req.Target.Version
	retire := req.Target.RetireOperationID
	switch mutation.Action {
	case "create":
		if expected != 0 || version != 1 || retire != "" {
			return Authorization{}, false
		}
	case "update":
		if expected <= 0 || version <= expected || retire != "" {
			return Authorization{}, false
		}
	case "delete":
		if expected <= 0 || expected != version || retire != req.Access.IntentID {
			return Authorization{}, false
		}
	default:
		return Authorization{}, false
	}
	return mutation.authorization(item, environment), true
}

func (m scopeMutation) authorization(item, environment string) Authorization {
	target := item
	if m.Action == "create" {
		target = environment
	}
	return Authorization{Object: target, Relation: "v_" + m.Action + string(m.Kind)}
}

func deriveScopeRole(scope Scope, profile Profile) RoleProfile {
	claims := map[string]string{
		"installation_id": scope.InstallationID, "account_id": scope.AccountID, "project_id": scope.ProjectID,
		"application_id": scope.ApplicationID, "environment_id": scope.EnvironmentID, "kind": scope.Kind,
		"resource_id": scope.ResourceID, "version": scope.Version, "vault_purpose": string(scope.Purpose),
		"vault_op": string(scope.Operation), "authz_object": scope.AuthzObject, "relation": scope.Relation,
		"vault_path": scope.VaultPath, "acl_digest": scope.ACLDigest,
	}
	profileRole := RoleProfile{
		VaultProfileDigest: scope.VaultProfileDigest, ACLDigest: scope.ACLDigest, BoundClaims: claims,
		RoleType: "jwt", UserClaim: "sub", BoundAudiences: []string{profile.VaultAudience}, BoundClaimsType: "string",
		TokenType: "service", TokenNumUses: 1, TokenNoDefaultPolicy: true, TokenTTL: profile.TokenTTL,
		TokenExplicitMaxTTL: profile.TokenExplicitMaxTTL, ClockSkewLeeway: -1, ExpirationLeeway: -1, NotBeforeLeeway: -1,
	}
	if isScopeMutation(scope.Purpose) {
		profileRole.BoundSubject = scope.SubjectID
		claims["intent_id"], claims["client_id"] = scope.IntentID, scope.ClientID
	}
	return profileRole
}

func digestScopeObject(value any) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Transform(data)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}
