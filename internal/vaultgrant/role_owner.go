// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	roleOwnerPath        = "/v1/read-back-role"
	projectionOwnerPath  = "/v1/read-back-projection"
	maxRoleOwnerRequest  = 8 << 10
	maxRoleOwnerResponse = 16 << 10
)

// RoleOwner reads the exact role proof from the installed Vault role owner.
// Issuer verifies the returned proof with the separate pinned signing key.
type RoleOwner struct {
	installation  string
	caller        string
	profileDigest string
	authMode      vaultkv.AuthMode
	client        *ownerhttp.Client
}

var _ RoleReader = (*RoleOwner)(nil)

type roleOwnerRequest struct {
	Version        int            `json:"version"`
	InstallationID string         `json:"installationId"`
	AttemptID      string         `json:"attemptId"`
	Caller         string         `json:"caller"`
	MetadataHash   string         `json:"metadataHash"`
	StartedAtMS    string         `json:"startedAtMs"`
	DeadlineMS     string         `json:"deadlineMs"`
	ProfileDigest  string         `json:"profileDigest"`
	Scope          roleOwnerScope `json:"scope"`
}

type roleOwnerScope struct {
	AccountID       string            `json:"accountId"`
	ProjectID       string            `json:"projectId"`
	ApplicationID   string            `json:"applicationId"`
	EnvironmentID   string            `json:"environmentId"`
	Kind            string            `json:"kind"`
	ResourceID      string            `json:"resourceId"`
	ResourceVersion string            `json:"resourceVersion"`
	RPC             string            `json:"rpc"`
	Purpose         vaultkv.Purpose   `json:"purpose"`
	Operation       vaultkv.Operation `json:"operation"`
	SubjectID       string            `json:"subjectId,omitempty"`
	ClientID        string            `json:"clientId,omitempty"`
	IntentID        string            `json:"intentId,omitempty"`
	ACLPath         string            `json:"aclPath,omitempty"`
	ACLDigest       string            `json:"aclDigest,omitempty"`
	ScopeDigest     string            `json:"scopeDigest,omitempty"`
}

type roleOwnerResponse struct {
	Version      int    `json:"version"`
	AttemptID    string `json:"attemptId"`
	MetadataHash string `json:"metadataHash"`
	RoleJWS      string `json:"roleJws"`
}

type roleOwnerProof struct {
	raw     string
	compact jwsv1.Compact
	claims  roleClaims
	pending bool
}

// NewRoleOwner binds the installation, exchange caller, Vault profile and peer.
func NewRoleOwner(installation, caller, profileDigest string, config ownerhttp.Config) (*RoleOwner, error) {
	return newRoleOwner(installation, caller, profileDigest, "", roleOwnerPath, config)
}

// NewProjectionOwner binds the direct JWT flow to a separate, mTLS-protected read-back API.
func NewProjectionOwner(installation, caller, profileDigest string, config ownerhttp.Config) (*RoleOwner, error) {
	return newRoleOwner(installation, caller, profileDigest, vaultkv.AuthKanameJWT, projectionOwnerPath, config)
}

func newRoleOwner(installation, caller, profileDigest string, mode vaultkv.AuthMode, endpoint string, config ownerhttp.Config) (*RoleOwner, error) {
	if config.Timeout == 0 {
		config.Timeout = maxWindow
	}
	if !jwsv1.ValidID(installation) || !validCaller(caller) || !sha256Tag.MatchString(profileDigest) ||
		config.Timeout < 0 || config.Timeout > maxWindow {
		return nil, errors.New("invalid Vault role owner configuration")
	}
	config.Path = endpoint
	config.RequestLimit, config.ResponseLimit = maxRoleOwnerRequest, maxRoleOwnerResponse
	client, err := ownerhttp.New(config)
	if err != nil {
		return nil, err
	}
	return &RoleOwner{installation: installation, caller: caller, profileDigest: profileDigest, authMode: mode, client: client}, nil
}

func (c *RoleOwner) ReadBackRole(ctx context.Context, request RoleRequest) (string, error) {
	proof, err := c.readBackRole(ctx, request)
	if proof.pending {
		return "", vaultkv.ErrUnavailable
	}
	return proof.raw, err
}

func (c *RoleOwner) readBackRole(ctx context.Context, request RoleRequest) (roleOwnerProof, error) {
	if c == nil || c.client == nil || ctx.Err() != nil {
		return roleOwnerProof{}, vaultkv.ErrUnavailable
	}
	started, deadline := request.StartedAt.UTC(), request.Deadline.UTC()
	expires := deadline.Truncate(time.Second)
	if c.authMode == vaultkv.AuthProtectedOAuth {
		expires = deadline
	}
	now := time.Now().UTC()
	scope := request.Scope
	if request.AuthMode != c.authMode || scope.InstallationID != c.installation ||
		scope.VaultProfileDigest != c.profileDigest || request.Caller != c.caller ||
		!jwsv1.ValidJTI(scope.AttemptID) || !sha256Tag.MatchString(request.MetadataHash) ||
		!started.Equal(started.Truncate(time.Millisecond)) || !deadline.Equal(deadline.Truncate(time.Millisecond)) ||
		started.UnixMilli() <= 0 || started.After(now) || !deadline.After(started) || deadline.Sub(started) > maxWindow ||
		!now.Before(expires) || expires.Unix() > jwsv1.MaxSafeEpoch {
		return roleOwnerProof{}, vaultkv.ErrUnavailable
	}
	projected, ok := projectRoleOwnerScope(scope)
	if !ok {
		return roleOwnerProof{}, vaultkv.ErrUnavailable
	}
	packet := roleOwnerRequest{
		Version: 1, InstallationID: c.installation, AttemptID: scope.AttemptID, Caller: c.caller,
		MetadataHash: request.MetadataHash, StartedAtMS: decimal(started.UnixMilli()), DeadlineMS: decimal(deadline.UnixMilli()),
		ProfileDigest: c.profileDigest, Scope: projected,
	}
	if c.authMode == vaultkv.AuthKanameJWT || c.authMode == vaultkv.AuthProtectedOAuth {
		if !validRoleOwnerIdentity(scope) || !sha256Tag.MatchString(scope.ACLDigest) || scope.ACL.Path == "" {
			return roleOwnerProof{}, vaultkv.ErrUnavailable
		}
		packet.Version = 2
		packet.Scope.SubjectID, packet.Scope.ClientID = scope.SubjectID, scope.ClientID
		packet.Scope.ACLPath, packet.Scope.ACLDigest, packet.Scope.ScopeDigest = scope.ACL.Path, scope.ACLDigest, scope.RoleDigest
	}
	payload, err := json.Marshal(packet)
	if err != nil {
		return roleOwnerProof{}, vaultkv.ErrUnavailable
	}
	canonical, err := jcs.Transform(payload)
	if err != nil {
		return roleOwnerProof{}, vaultkv.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, expires)
	defer cancel()
	raw, err := c.client.Post(ctx, canonical)
	if err != nil {
		return roleOwnerProof{}, vaultkv.ErrUnavailable
	}
	var reply roleOwnerResponse
	if !jwsv1.DecodeCanonical(raw, &reply) || reply.Version != packet.Version ||
		reply.AttemptID != packet.AttemptID || reply.MetadataHash != packet.MetadataHash {
		return roleOwnerProof{}, vaultkv.ErrUnavailable
	}
	now = time.Now().UTC()
	proof, ok := parseRoleOwnerProof(reply.RoleJWS, packet, scope, c.authMode, started, expires, now)
	if ctx.Err() != nil || !now.Before(expires) || !ok {
		return roleOwnerProof{}, vaultkv.ErrUnavailable
	}
	return proof, nil
}

func projectRoleOwnerScope(scope Scope) (roleOwnerScope, bool) {
	version, err := strconv.ParseInt(scope.Version, 10, 64)
	expected, expectedErr := strconv.ParseInt(scope.ExpectedVersion, 10, 64)
	if err != nil || version <= 0 || decimal(version) != scope.Version || expectedErr != nil || decimal(expected) != scope.ExpectedVersion ||
		!jwsv1.ValidID(scope.AccountID) || !jwsv1.ValidID(scope.ProjectID) ||
		!jwsv1.ValidApplicationID(scope.ApplicationID) || !jwsv1.ValidEnvironmentID(scope.EnvironmentID) ||
		!vaultinput.ValidItemID(scope.Kind, scope.ResourceID) || !sha256Tag.MatchString(scope.RoleDigest) ||
		!sha256Tag.MatchString(scope.ACLDigest) || scope.Role == "" || scope.Policy == "" || scope.VaultPath == "" {
		return roleOwnerScope{}, false
	}
	projected := roleOwnerScope{
		AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID,
		Kind: scope.Kind, ResourceID: scope.ResourceID, ResourceVersion: scope.Version,
		RPC: scope.RPC, Purpose: scope.Purpose, Operation: scope.Operation,
	}
	req := vaultkv.GrantRequest{
		Access:       vaultkv.Access{RPC: scope.RPC, IntentID: scope.IntentID, ExpectedVersion: expected},
		Target:       vaultkv.Target{Kind: vaultkv.Kind(scope.Kind), ResourceID: scope.ResourceID, EnvironmentID: scope.EnvironmentID, Version: version},
		MarkerDigest: scope.MarkerDigest, Purpose: scope.Purpose, Operation: scope.Operation,
	}
	if isScopeMutation(scope.Purpose) {
		if !validRoleOwnerIdentity(scope) || scope.OperationID != scope.IntentID {
			return roleOwnerScope{}, false
		}
		if scopeMutations[scope.RPC].Action == "delete" {
			req.Target.RetireOperationID = scope.IntentID
		}
		projected.SubjectID, projected.ClientID, projected.IntentID = scope.SubjectID, scope.ClientID, scope.IntentID
	} else if scope.OperationID != "" {
		return roleOwnerScope{}, false
	}
	_, operationOK := scopeACL(req, "", scope.VaultPath)
	_, rpcOK := scopeAuthorizations(req)
	return projected, operationOK && rpcOK
}

func validRoleOwnerIdentity(scope Scope) bool {
	kind, id, found := strings.Cut(scope.SubjectID, ":")
	return found && (kind == "user" || kind == "service_account") && jwsv1.ValidID(id) && jwsv1.ValidID(scope.ClientID)
}

func parseRoleOwnerProof(raw string, request roleOwnerRequest, scope Scope, mode vaultkv.AuthMode, started, expires, now time.Time) (roleOwnerProof, bool) {
	var proof protectedRoleClaims
	var target any = &proof.roleClaims
	if mode == vaultkv.AuthProtectedOAuth {
		target = &proof
	}
	compact, ok := jwsv1.DecodeBounded(raw, roleProofType(mode), maxEvidenceBytes, target)
	pending := false
	if !ok && mode == vaultkv.AuthProtectedOAuth &&
		isHumanConfigRead(scope.SubjectID, scope.Kind, scope.RPC, scope.Purpose, scope.Operation) {
		proof = protectedRoleClaims{}
		compact, ok = jwsv1.DecodeBounded(raw, projectionPendingType, maxEvidenceBytes, &proof)
		pending = ok
	}
	claims := proof.roleClaims
	validMode := claims.matchesMode(mode)
	if pending {
		validMode = claims.SV == 2 && claims.ProjectionRevision == "" && claims.ProjectionDigest == ""
	}
	if !ok || !validMode ||
		claims.InstallationID != request.InstallationID || claims.AttemptID != request.AttemptID || claims.Caller != request.Caller ||
		claims.MetadataHash != request.MetadataHash || claims.VaultProfileDigest != request.ProfileDigest ||
		claims.StartedAtMS != request.StartedAtMS || claims.DeadlineMS != request.DeadlineMS || claims.VaultPath != scope.VaultPath ||
		claims.Role != scope.Role || claims.Policy != scope.Policy || claims.RoleDigest != scope.RoleDigest || claims.ACLDigest != scope.ACLDigest ||
		!jwsv1.ValidJTI(claims.JTI) || claims.JTI == request.AttemptID {
		return roleOwnerProof{}, false
	}
	if mode == vaultkv.AuthProtectedOAuth {
		if !now.Before(expires) || request.DeadlineMS != decimal(expires.UnixMilli()) ||
			proof.Expiry != projectionNumericDate(expires) {
			return roleOwnerProof{}, false
		}
	} else if claims.ExpiresAt <= now.Unix() || claims.ExpiresAt > expires.Unix() {
		return roleOwnerProof{}, false
	}
	observedMS, err := strconv.ParseInt(claims.ObservedAtMS, 10, 64)
	observed := time.UnixMilli(observedMS)
	if err != nil || decimal(observedMS) != claims.ObservedAtMS || observed.Before(started) || observed.After(now) ||
		claims.IssuedAt < observed.Unix() || claims.IssuedAt > now.Unix() || claims.NotBefore != claims.IssuedAt {
		return roleOwnerProof{}, false
	}
	return roleOwnerProof{raw: raw, compact: compact, claims: claims, pending: pending}, true
}
