// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package vaultkv binds each Iori KV v2 operation to an immutable physical path.
package vaultkv

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var (
	// ErrConfigACLNotApplied is returned before dispatch after the private
	// owner confirms the candidate is authorized and its applied ACL is pending.
	ErrConfigACLNotApplied = errors.New("Config read ACL not applied")

	ErrInvalid          = errors.New("invalid Vault operation")
	ErrUnavailable      = errors.New("Vault operation unavailable")
	ErrPermissionDenied = errors.New("Vault grant denied")
	ErrCASConflict      = errors.New("Vault compare-and-set rejected")
	ErrNotFound         = errors.New("Vault version absent")
	ErrMarkerMismatch   = errors.New("Vault operation does not match the reserved document")
)

const MarkerPrefix = "_iori_operation_"

// MaxTokenTTLSeconds is the v1 ceiling for the attested one-use Vault token.
const MaxTokenTTLSeconds = 5

type Kind string

const (
	KindSecret Kind = "secret"
	KindConfig Kind = "config"
)

// Target identifies the source of truth for the path and grant. RetireOperationID
// selects the separate delete marker at the expected version.
type Target struct {
	AccountID         string
	ProjectID         string
	ApplicationID     string
	EnvironmentID     string
	Kind              Kind
	ResourceID        string
	Version           int64
	RetireOperationID string
}

// Access carries the original authenticated actor and the durable coordinates
// the issuer must attest for this exact operation.
type Access struct {
	Actor                     access.Actor
	RPC                       string
	IntentID                  string
	ExpectedVersion           int64
	RegistrationSourceVersion time.Time
}

type Purpose string

const (
	PurposeWrite     Purpose = "write"
	PurposeRecover   Purpose = "recover"
	PurposeRead      Purpose = "read"
	PurposeReference Purpose = "reference"
)

type Operation string

const (
	OperationCASCreate   Operation = "cas_create"
	OperationSubkeysRead Operation = "subkeys_read"
	OperationDataRead    Operation = "data_read"
)

// GrantRequest binds the issuer to the operation and a fresh attempt. Path is
// relative to the KV mount. MarkerDigest is over the reserved marker name.
type GrantRequest struct {
	Access       Access
	Target       Target
	Path         string
	Endpoint     Endpoint
	AttemptID    string
	StartedAt    time.Time
	Deadline     time.Time
	MarkerDigest string
	Purpose      Purpose
	Operation    Operation
}

// Grant contains the verified exchange result. Login mode also carries its
// attested role, policy and resulting token lifetime ceiling.
type Grant struct {
	Request     GrantRequest
	Mode        AuthMode
	Role        string
	Policy      string
	JWT         string
	ExpiresAt   time.Time
	MaxTokenTTL int
}

// GrantIssuer must use the original actor capability, verify the installed
// authorization profile, and verify the returned JWT's signature, claims and
// freshness against the current request. Each call is a new exchange.
// An issuer may report access.ErrUnauthenticated or ErrPermissionDenied.
type GrantIssuer interface {
	Issue(ctx context.Context, request GrantRequest) (Grant, error)
}

// Path returns the canonical relative KV path for a server-resolved target.
func (*Client) Path(target Target) (string, error) {
	return targetPath(target)
}

func targetPath(target Target) (string, error) {
	if !jwsv1.ValidID(target.AccountID) || !jwsv1.ValidID(target.ProjectID) ||
		!jwsv1.ValidApplicationID(target.ApplicationID) || !jwsv1.ValidEnvironmentID(target.EnvironmentID) ||
		!vaultinput.ValidItemID(string(target.Kind), target.ResourceID) || target.Version <= 0 {
		return "", ErrInvalid
	}
	base := strings.Join([]string{
		target.AccountID, target.ProjectID, target.EnvironmentID, string(target.Kind), target.ResourceID,
	}, "/")
	version := strconv.FormatInt(target.Version, 10)
	if target.RetireOperationID == "" {
		return base + "/" + version, nil
	}
	if !ids.IsValid(target.RetireOperationID, "ior") {
		return "", ErrInvalid
	}
	return base + "/retire/" + version + "/" + target.RetireOperationID, nil
}

func validAccess(actor Access, target Target, purpose Purpose) bool {
	principal, id, ok := strings.Cut(actor.Actor.SubjectID, ":")
	if !ok || (principal != "user" && principal != "service_account") || !jwsv1.ValidID(id) ||
		!jwsv1.ValidID(actor.Actor.ClientID) || !registrationversion.Valid(actor.RegistrationSourceVersion) {
		return false
	}
	switch purpose {
	case PurposeWrite, PurposeRecover:
		if !ids.IsValid(actor.IntentID, "ior") {
			return false
		}
		switch actor.RPC {
		case ioriv1.SecretService_Create_FullMethodName, ioriv1.ConfigService_Create_FullMethodName:
			return mutationKind(actor.RPC, target.Kind) && target.RetireOperationID == "" &&
				actor.ExpectedVersion == 0 && target.Version == 1
		case ioriv1.SecretService_Update_FullMethodName, ioriv1.ConfigService_Update_FullMethodName:
			return mutationKind(actor.RPC, target.Kind) && target.RetireOperationID == "" &&
				actor.ExpectedVersion > 0 && target.Version > actor.ExpectedVersion
		case ioriv1.SecretService_Delete_FullMethodName, ioriv1.ConfigService_Delete_FullMethodName:
			return mutationKind(actor.RPC, target.Kind) && target.RetireOperationID == actor.IntentID &&
				actor.ExpectedVersion == target.Version
		}
	case PurposeRead:
		return publishedAccess(actor, target) &&
			((target.Kind == KindSecret && actor.RPC == ioriv1.SecretService_ReadValue_FullMethodName) ||
				(target.Kind == KindConfig && actor.RPC == ioriv1.ConfigService_Get_FullMethodName))
	case PurposeReference:
		return publishedAccess(actor, target) &&
			(actor.RPC == ioriv1.EnvironmentService_ValidateSpec_FullMethodName ||
				actor.RPC == ioriv1.EnvironmentService_ReplaceSpec_FullMethodName)
	}
	return false
}

func publishedAccess(actor Access, target Target) bool {
	return actor.IntentID == "" && actor.ExpectedVersion == 0 && target.RetireOperationID == ""
}

func mutationKind(rpc string, kind Kind) bool {
	switch rpc {
	case ioriv1.SecretService_Create_FullMethodName, ioriv1.SecretService_Update_FullMethodName,
		ioriv1.SecretService_Delete_FullMethodName:
		return kind == KindSecret
	default:
		return kind == KindConfig
	}
}

// MarkerName derives the reserved KV key from a stored canonical base64url nonce.
func MarkerName(nonce string) (string, error) {
	encoding := base64.RawURLEncoding.Strict()
	if len(nonce) < encoding.EncodedLen(16) || len(nonce) > encoding.EncodedLen(32) {
		return "", ErrInvalid
	}
	decoded, err := encoding.DecodeString(nonce)
	if err != nil || encoding.EncodeToString(decoded) != nonce {
		return "", ErrInvalid
	}
	return MarkerPrefix + nonce, nil
}

func markerDigest(name string) string {
	digest := sha256.Sum256([]byte(name))
	return "sha256:" + hex.EncodeToString(digest[:])
}
