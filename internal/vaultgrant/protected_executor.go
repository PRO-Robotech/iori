// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/guardtiming"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

var errProtectedExecutorConfig = errors.New("invalid protected Vault executor configuration")

// ProtectedExecutorConfig pins the registration model and the input HMAC
// keys, including keys retained for existing write intents.
type ProtectedExecutorConfig struct {
	ModelRevision string
	ModelDigest   string
	Keys          *vaultinput.KeyRing

	HumanProjectionPrimaryClientID string
	HumanProjectionReads           HumanProjectionReadStore
}

type primaryCredentialAuthority interface {
	Audience() string
	Issuer() string
	Revalidate(context.Context, access.Actor) error
	Check(context.Context, access.Actor, string, string) (bool, error)
}

type vaultCredentialAuthority interface {
	Audience() string
	Issuer() string
	Authenticate(context.Context, string) (access.Actor, error)
	WithOriginalCredential(context.Context, access.Actor, [sha256.Size]byte,
		func(context.Context) error, func(context.Context, []byte) error) error
}

// HumanProjectionReadStore retains discovery scopes for already authorized
// human readers. It receives neither their credentials nor resource values.
type HumanProjectionReadStore interface {
	ReadVaultHumanProjectionScope(context.Context, string, store.VaultHumanProjectionScope) (bool, error)
	RecordVaultHumanProjectionRead(context.Context, store.VaultHumanProjectionRead) error
}

// ProtectedProjectionReader fetches the latest applied ACL for the exact scope.
type ProtectedProjectionReader interface {
	ReadApplied(context.Context, Scope, string) (AppliedProjection, error)
}

// ProtectedDispatcher sends the operation and original JWT to the installed
// mTLS-protected route. It consumes all credential bytes before returning.
type ProtectedDispatcher interface {
	Dispatch(context.Context, vaultkv.ProtectedOperation, string, []byte) (vaultkv.ProtectedResponse, error)
}

// ProtectedExecutor prepares and dispatches one protected OAuth operation.
type ProtectedExecutor struct {
	resourceVerification
	primary    primaryCredentialAuthority
	vault      vaultCredentialAuthority
	projection ProtectedProjectionReader
	signer     *ProtectedProofSigner
	dispatcher ProtectedDispatcher
	keys       *vaultinput.KeyRing

	humanProjectionPrimaryClientID string
	humanProjectionReads           HumanProjectionReadStore
}

var _ vaultkv.ProtectedExecutor = (*ProtectedExecutor)(nil)

func NewProtectedExecutor(cfg ProtectedExecutorConfig, primary primaryCredentialAuthority, vault vaultCredentialAuthority,
	snapshot SnapshotStore, model ModelReader, projection ProtectedProjectionReader, signer *ProtectedProofSigner,
	dispatcher ProtectedDispatcher,
) (*ProtectedExecutor, error) {
	if signer == nil || cfg.Keys == nil || !protectedDependencies(primary, vault, snapshot, model, projection, dispatcher) ||
		signer.profile.profile.AuthMode != vaultkv.AuthProtectedOAuth ||
		vault.Audience() != signer.profile.profile.VaultAudience || vault.Issuer() != signer.profile.oauthIssuer ||
		primary.Issuer() != vault.Issuer() || primary.Audience() == "" || primary.Audience() == vault.Audience() ||
		!validModelRevision(cfg.ModelRevision) || !sha256Tag.MatchString(cfg.ModelDigest) ||
		(cfg.HumanProjectionPrimaryClientID == "") != (cfg.HumanProjectionReads == nil) ||
		(cfg.HumanProjectionPrimaryClientID != "" && (!protectedDependencies(cfg.HumanProjectionReads) ||
			signer.profile.clientBindings[cfg.HumanProjectionPrimaryClientID] == "")) {
		return nil, errProtectedExecutorConfig
	}
	return &ProtectedExecutor{
		resourceVerification: resourceVerification{store: snapshot, model: model, modelRevision: cfg.ModelRevision, modelDigest: cfg.ModelDigest},
		primary:              primary, vault: vault, projection: projection, signer: signer, dispatcher: dispatcher, keys: cfg.Keys,
		humanProjectionPrimaryClientID: cfg.HumanProjectionPrimaryClientID, humanProjectionReads: cfg.HumanProjectionReads,
	}, nil
}

func protectedDependencies(dependencies ...any) bool {
	for _, dependency := range dependencies {
		if dependency == nil {
			return false
		}
		value := reflect.ValueOf(dependency)
		switch value.Kind() {
		case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
			if value.IsNil() {
				return false
			}
		}
	}
	return true
}

type protectedCredentialContextKey struct{}

type protectedCredentialBinding struct {
	executor *ProtectedExecutor
	lifetime context.Context
	primary  access.Actor
	token    ProtectedToken
}

// BindCredential establishes the exact pair of admitted actors before the
// public request can reserve a mutation. The returned request context carries
// only the opaque Kaname actor capability and digest.
func (e *ProtectedExecutor) BindCredential(ctx context.Context, primary access.Actor, bearer string) (context.Context, context.CancelFunc, error) {
	if e == nil || ctx.Err() != nil {
		return nil, nil, vaultkv.ErrUnavailable
	}
	if bearer == "" || ctx.Value(protectedCredentialContextKey{}) != nil || !time.Now().Before(primary.ExpiresAt) {
		return nil, nil, access.ErrUnauthenticated
	}
	if err := e.primary.Revalidate(ctx, primary); err != nil {
		return nil, nil, protectedExecutionError(ctx, err)
	}
	vaultActor, err := e.vault.Authenticate(ctx, bearer)
	if err != nil {
		return nil, nil, protectedExecutionError(ctx, err)
	}
	principal, subject, typed := strings.Cut(primary.SubjectID, ":")
	if !typed || (principal != "user" && principal != "service_account") ||
		!jwsv1.ValidID(subject) || !jwsv1.ValidID(primary.ClientID) || !jwsv1.ValidID(vaultActor.ClientID) ||
		(primary.AccountID != "" && !jwsv1.ValidID(primary.AccountID)) ||
		(primary.AccountID == "" && principal == "service_account") ||
		primary.SubjectID != vaultActor.SubjectID || primary.AccountID != vaultActor.AccountID ||
		e.signer.profile.clientBindings[primary.ClientID] != vaultActor.ClientID {
		return nil, nil, access.ErrUnauthenticated
	}
	expiry := earlierDeadline(primary.ExpiresAt, vaultActor.ExpiresAt)
	if !time.Now().Before(expiry) {
		return nil, nil, access.ErrUnauthenticated
	}
	lifetime, finish := context.WithDeadline(ctx, expiry)
	if lifetime.Err() != nil {
		finish()
		return nil, nil, vaultkv.ErrUnavailable
	}
	return context.WithValue(lifetime, protectedCredentialContextKey{}, protectedCredentialBinding{
		executor: e, lifetime: lifetime, primary: primary,
		token: ProtectedToken{Actor: vaultActor, Issuer: e.vault.Issuer(), Audience: e.vault.Audience(), Digest: sha256.Sum256([]byte(bearer))},
	}), finish, nil
}

// Execute verifies the durable Iori state both before the projection read
// and again just before signing and lending the original Vault-audience JWT.
func (e *ProtectedExecutor) Execute(ctx context.Context, operation vaultkv.ProtectedOperation) (vaultkv.ProtectedResponse, error) {
	bound, ok := ctx.Value(protectedCredentialContextKey{}).(protectedCredentialBinding)
	if e == nil || !ok || bound.executor != e || bound.primary != operation.Request.Access.Actor {
		return vaultkv.ProtectedResponse{}, access.ErrUnauthenticated
	}
	now := time.Now()
	expiry := earlierDeadline(bound.primary.ExpiresAt, bound.token.Actor.ExpiresAt)
	if !now.Before(expiry) {
		return vaultkv.ProtectedResponse{}, access.ErrUnauthenticated
	}
	if bound.lifetime.Err() != nil || ctx.Err() != nil {
		return vaultkv.ProtectedResponse{}, vaultkv.ErrUnavailable
	}
	if deadline, ok := ctx.Deadline(); ok {
		expiry = earlierDeadline(expiry, deadline)
	}
	if deadline, ok := bound.lifetime.Deadline(); ok {
		expiry = earlierDeadline(expiry, deadline)
	}
	operation.Request.Deadline = earlierDeadline(expiry, operation.Request.Deadline).UTC().Truncate(time.Millisecond)
	request := operation.Request
	if !validProtectedWindow(request.StartedAt, now.UTC().Truncate(time.Millisecond), request.Deadline, now) {
		return vaultkv.ProtectedResponse{}, vaultkv.ErrUnavailable
	}
	ctx, finish := context.WithDeadline(ctx, request.Deadline)
	defer finish()
	stop := context.AfterFunc(bound.lifetime, finish)
	defer stop()

	scope, err := Derive(request, e.signer.profile.profile)
	if err != nil || operation.ValidateBody() != nil {
		return vaultkv.ProtectedResponse{}, vaultkv.ErrInvalid
	}
	projectionScope, err := e.signer.Scope(request, bound.token)
	if err != nil {
		return vaultkv.ProtectedResponse{}, vaultkv.ErrInvalid
	}
	if err := e.checkSnapshot(ctx, request, scope); err != nil {
		guardtiming.ProtectedFailure(ctx, operation.Request.Purpose, guardtiming.APISnapshot, now)
		return vaultkv.ProtectedResponse{}, err
	}
	if err := e.retainHumanReadProjection(ctx, bound.primary, scope, request); err != nil {
		guardtiming.ProtectedFailure(ctx, operation.Request.Purpose, guardtiming.APIRetain, now)
		return vaultkv.ProtectedResponse{}, protectedExecutionError(ctx, err)
	}
	projection, err := e.readProjection(ctx, projectionScope, bound.token)
	if err != nil {
		guardtiming.ProtectedFailure(ctx, operation.Request.Purpose, guardtiming.APIProjection, now)
		if ctx.Err() == nil && err == vaultkv.ErrConfigACLNotApplied &&
			isHumanConfigRead(scope.SubjectID, scope.Kind, scope.RPC, scope.Purpose, scope.Operation) {
			return vaultkv.ProtectedResponse{}, err
		}
		return vaultkv.ProtectedResponse{}, protectedExecutionError(ctx, err)
	}
	return e.dispatch(ctx, operation, bound, scope, projection)
}

func (e *ProtectedExecutor) readProjection(ctx context.Context, scope Scope, token ProtectedToken) (AppliedProjection, error) {
	digest, err := digestScopeObject(struct {
		AttemptID   string `json:"attempt_id"`
		ScopeDigest string `json:"scope_digest"`
		TokenDigest string `json:"token_digest"`
	}{scope.AttemptID, scope.RoleDigest, "sha256:" + hex.EncodeToString(token.Digest[:])})
	if err != nil {
		return AppliedProjection{}, vaultkv.ErrUnavailable
	}
	return e.projection.ReadApplied(ctx, scope, digest)
}

func (e *ProtectedExecutor) dispatch(ctx context.Context, operation vaultkv.ProtectedOperation, bound protectedCredentialBinding,
	scope Scope, projection AppliedProjection,
) (vaultkv.ProtectedResponse, error) {
	started := time.Now()
	step := guardtiming.APICredential
	var proof string
	var dispatched bool
	var reply vaultkv.ProtectedResponse
	err := e.vault.WithOriginalCredential(ctx, bound.token.Actor, bound.token.Digest, func(ctx context.Context) error {
		step = guardtiming.APIPrimary
		if err := e.primary.Revalidate(ctx, bound.primary); err != nil {
			return err
		}
		step = guardtiming.APIRegistration
		if err := e.checkModel(ctx, scope); err != nil {
			return err
		}
		step = guardtiming.APIDispatchSnapshot
		if err := e.checkDispatchSnapshot(ctx, operation, scope); err != nil {
			return err
		}
		if ctx.Err() != nil || bound.lifetime.Err() != nil {
			return vaultkv.ErrUnavailable
		}
		var err error
		step = guardtiming.APISignature
		proof, err = e.signer.Sign(time.Now(), operation, bound.token, projection)
		if err == nil {
			step = guardtiming.APIHandoff
		}
		return err
	}, func(ctx context.Context, original []byte) error {
		if dispatched || proof == "" || bound.lifetime.Err() != nil || ctx.Err() != nil ||
			!time.Now().Before(operation.Request.Deadline) || sha256.Sum256(original) != bound.token.Digest {
			return vaultkv.ErrUnavailable
		}
		dispatched = true
		var err error
		step = guardtiming.APIRoute
		reply, err = e.dispatcher.Dispatch(ctx, operation, proof, original)
		return err
	})
	if err != nil || !dispatched || bound.lifetime.Err() != nil || ctx.Err() != nil {
		clear(reply.Body)
		guardtiming.ProtectedFailure(ctx, operation.Request.Purpose, step, started)
		return vaultkv.ProtectedResponse{}, protectedExecutionError(ctx, err)
	}
	now := time.Now()
	if !now.Before(bound.primary.ExpiresAt) || !now.Before(bound.token.Actor.ExpiresAt) {
		clear(reply.Body)
		return vaultkv.ProtectedResponse{}, access.ErrUnauthenticated
	}
	if !now.Before(operation.Request.Deadline) {
		clear(reply.Body)
		return vaultkv.ProtectedResponse{}, vaultkv.ErrUnavailable
	}
	return reply, nil
}

func (e *ProtectedExecutor) checkDispatchSnapshot(ctx context.Context, operation vaultkv.ProtectedOperation, scope Scope) error {
	if operation.Request.Operation != vaultkv.OperationCASCreate {
		return e.checkSnapshot(ctx, operation.Request, scope)
	}
	intent, err := e.readPendingIntent(ctx, operation.Request, scope, scopeAddress(scope))
	if err != nil {
		return err
	}
	if !matchesProtectedWrite(e.keys, intent, operation.Body) {
		return vaultkv.ErrUnavailable
	}
	return nil
}

// matchesProtectedWrite rederives the original API input from the WAL-confirmed
// intent and the canonical CAS document validated by the executor.
func matchesProtectedWrite(keys *vaultinput.KeyRing, intent store.VaultGrantIntent, body []byte) bool {
	pending := intent.Pending
	marker, err := vaultkv.MarkerName(pending.Nonce)
	if err != nil {
		return false
	}
	var payload struct {
		Data map[string]string `json:"data"`
	}
	defer func() { clear(payload.Data) }()
	if json.Unmarshal(body, &payload) != nil || payload.Data[marker] != "1" {
		return false
	}
	delete(payload.Data, marker)
	if !slices.Equal(slices.Sorted(maps.Keys(payload.Data)), pending.Keys) {
		return false
	}
	original := vaultinput.Input{
		Kind: pending.Kind, Operation: pending.Action, TargetID: pending.ItemID,
		ExpectedVersion: pending.ExpectedVersion, Values: payload.Data,
	}
	if pending.Action == "create" {
		original.TargetID = pending.Address.EnvironmentID
	}
	saved := vaultinput.Digest{
		KeyID: intent.Fingerprint.KeyID, RuleVersion: intent.Fingerprint.RuleVersion, MAC: intent.Fingerprint.MAC,
	}
	matched, err := keys.Matches(original, saved)
	if err != nil {
		return false
	}
	if pending.Action != "create" {
		return matched
	}

	// Existing rows retain the resolved name. An omitted input name and an
	// explicit name can produce that same row; only the saved MAC disambiguates.
	original.Name = pending.Name
	named, err := keys.Matches(original, saved)
	return err == nil && (matched || named)
}

func earlierDeadline(first, second time.Time) time.Time {
	if second.Before(first) {
		return second
	}
	return first
}

func protectedExecutionError(ctx context.Context, err error) error {
	switch {
	case ctx.Err() != nil:
		return vaultkv.ErrUnavailable
	case errors.Is(err, access.ErrUnauthenticated):
		return access.ErrUnauthenticated
	case errors.Is(err, vaultkv.ErrPermissionDenied):
		return vaultkv.ErrPermissionDenied
	default:
		return vaultkv.ErrUnavailable
	}
}
