// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const projectionPendingType = "iori-vault-acl-pending+jwt"

func isHumanConfigRead(subject, kind, rpc string, purpose vaultkv.Purpose, operation vaultkv.Operation) bool {
	return isHumanProjectionSubject(subject) && kind == string(vaultkv.KindConfig) &&
		rpc == ioriv1.ConfigService_Get_FullMethodName && purpose == vaultkv.PurposeRead && operation == vaultkv.OperationDataRead
}

// Only the protected OAuth read-back uses a fractional NumericDate. The
// signed deadline_ms is integral and authoritative at both ends. Represent
// the same instant in seconds without converting the timestamp to a float.
type protectedRoleClaims struct {
	roleClaims
	Expiry json.Number `json:"exp"`
}

func projectionNumericDate(deadline time.Time) json.Number {
	return json.Number(decimal(deadline.Unix()) + deadline.UTC().Format(".999"))
}

// AppliedProjection is the currently applied ACL projection for an exact scope.
type AppliedProjection struct {
	Revision string
	Digest   string
}

func (p AppliedProjection) Valid() bool {
	return validModelRevision(p.Revision) && sha256Tag.MatchString(p.Digest)
}

// ProtectedProjectionOwner reads a fresh, signed projection through the
// external owner's pinned mTLS API.
type ProtectedProjectionOwner struct {
	owner    *RoleOwner
	audience string
	key      RoleKey
	timeout  time.Duration
}

// NewProtectedProjectionOwner configures the separate projection trust profile.
func NewProtectedProjectionOwner(installation, caller, profileDigest, audience string, key RoleKey,
	config ownerhttp.Config,
) (*ProtectedProjectionOwner, error) {
	if !trustName.MatchString(audience) || !validRoleKey(key) {
		return nil, errors.New("invalid protected Vault projection trust")
	}
	if config.Timeout == 0 {
		config.Timeout = maxWindow
	}
	owner, err := newRoleOwner(installation, caller, profileDigest, vaultkv.AuthProtectedOAuth, projectionOwnerPath, config)
	if err != nil {
		return nil, err
	}
	key.Key = slices.Clone(key.Key)
	return &ProtectedProjectionOwner{owner: owner, audience: audience, key: key, timeout: config.Timeout}, nil
}

// ReadApplied binds the exact scope and protected request digest to a fresh
// read-back challenge. The challenge travels in the v2 wire attemptId field.
func (c *ProtectedProjectionOwner) ReadApplied(ctx context.Context, scope Scope, requestDigest string) (AppliedProjection, error) {
	if c == nil || c.owner == nil || ctx.Err() != nil ||
		!jwsv1.ValidJTI(scope.AttemptID) || !sha256Tag.MatchString(requestDigest) ||
		scope.ActorExpiresAt.IsZero() || scope.VaultAudience == c.audience {
		return AppliedProjection{}, vaultkv.ErrUnavailable
	}
	started := time.Now().UTC().Truncate(time.Millisecond)
	deadline := started.Add(c.timeout)
	if scope.ActorExpiresAt.Before(deadline) {
		deadline = scope.ActorExpiresAt
	}
	if parent, ok := ctx.Deadline(); ok && parent.Before(deadline) {
		deadline = parent
	}
	challenge, err := uuid.NewRandom()
	if err != nil || challenge.String() == scope.AttemptID {
		return AppliedProjection{}, vaultkv.ErrUnavailable
	}
	scope.AttemptID = challenge.String()
	deadline = deadline.UTC().Truncate(time.Millisecond)
	proof, err := c.owner.readBackRole(ctx, RoleRequest{
		Scope: scope, AuthMode: vaultkv.AuthProtectedOAuth, MetadataHash: requestDigest, Caller: c.owner.caller,
		StartedAt: started, Deadline: deadline,
	})
	if err != nil || proof.compact.KeyID != c.key.KeyID ||
		proof.claims.Issuer != c.key.Issuer || proof.claims.Audience != c.audience ||
		!ed25519.Verify(c.key.Key, proof.compact.SigningInput, proof.compact.Signature) ||
		ctx.Err() != nil || !time.Now().Before(deadline) {
		return AppliedProjection{}, vaultkv.ErrUnavailable
	}
	if proof.pending {
		return AppliedProjection{}, vaultkv.ErrConfigACLNotApplied
	}
	return AppliedProjection{Revision: proof.claims.ProjectionRevision, Digest: proof.claims.ProjectionDigest}, nil
}
