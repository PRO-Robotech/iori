// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ProjectionCandidateRequest locates one candidate for a fresh projector
// challenge. The candidate can only attest current Iori and IAM state.
type ProjectionCandidateRequest struct {
	InstallationID string                      `json:"installationId"`
	ProfileDigest  string                      `json:"profileDigest"`
	AttemptID      string                      `json:"attemptId"`
	Scope          ProjectionCandidateSelector `json:"scope"`
}

// ProjectionCandidateSelector gives the exact coordinates already known to
// the projector. ClientID identifies the installed Vault OAuth client.
type ProjectionCandidateSelector struct {
	AccountID       string          `json:"accountId"`
	ProjectID       string          `json:"projectId"`
	ApplicationID   string          `json:"applicationId"`
	EnvironmentID   string          `json:"environmentId"`
	Kind            string          `json:"kind"`
	ResourceID      string          `json:"resourceId"`
	ResourceVersion string          `json:"resourceVersion"`
	RPC             string          `json:"rpc"`
	Purpose         vaultkv.Purpose `json:"purpose"`
	SubjectID       string          `json:"subjectId"`
	ClientID        string          `json:"clientId"`
	IntentID        string          `json:"intentId,omitempty"`
}

// ProjectionCandidate contains the metadata needed to compare the canonical
// desired scope with an applied ACL. It carries no KV material or credentials.
type ProjectionCandidate struct {
	Scope                     ProjectionCandidateSelector `json:"scope"`
	Operation                 vaultkv.Operation           `json:"operation"`
	VaultPath                 string                      `json:"vaultPath"`
	ACL                       ACLProfile                  `json:"acl"`
	ACLDigest                 string                      `json:"aclDigest"`
	ScopeDigest               string                      `json:"scopeDigest"`
	Role                      string                      `json:"role"`
	Policy                    string                      `json:"policy"`
	ExpectedVersion           string                      `json:"expectedVersion"`
	RegistrationSourceVersion string                      `json:"registrationSourceVersion"`
	MarkerDigest              string                      `json:"markerDigest,omitempty"`
}

// ProjectionSubjectChecker checks a live exact IAM relation under the private
// effect-reader identity. OAuth session admission occurs at the protected route.
type ProjectionSubjectChecker interface {
	CheckSubject(ctx context.Context, subject, object, relation string) (bool, error)
}

type ProjectionAuthorityConfig struct {
	Profile          Profile
	ClientBindings   map[string]string
	ModelRevision    string
	ModelDigest      string
	PendingIntents   PendingProjectionStore
	Published        PublishedProjectionStore
	ProjectInventory ProjectProjectionStore
	HumanProjection  HumanProjectionStore
}

type ProjectionAuthority struct {
	resourceVerification
	profile          Profile
	clientBindings   map[string]string
	vaultClients     map[string]string // Empty primary client denotes a non-unique reverse binding.
	subjects         ProjectionSubjectChecker
	pending          PendingProjectionStore
	published        PublishedProjectionStore
	projectInventory ProjectProjectionStore
	humanProjection  HumanProjectionStore
}

type projectionIntentReader func(context.Context, store.Address, string, string, string) (store.VaultGrantIntent, error)

type humanProjectionIntentStore interface {
	SnapshotStore
	HumanProjectionStore
	ReadVaultHumanProjectionGrantIntent(context.Context, string, store.VaultHumanProjectionScope, string, string, string) (store.VaultGrantIntent, error)
}

func NewProjectionAuthority(cfg ProjectionAuthorityConfig, snapshot SnapshotStore, model ModelReader,
	subjects ProjectionSubjectChecker,
) (*ProjectionAuthority, error) {
	invalid := errors.New("invalid Vault projection authority configuration")
	if cfg.Profile.AuthMode != vaultkv.AuthProtectedOAuth || !validScopeProfile(cfg.Profile) ||
		!validModelRevision(cfg.ModelRevision) || !sha256Tag.MatchString(cfg.ModelDigest) ||
		len(cfg.ClientBindings) == 0 || !protectedDependencies(snapshot, model, subjects) {
		return nil, invalid
	}
	vaultClients := make(map[string]string, len(cfg.ClientBindings))
	for primary, vault := range cfg.ClientBindings {
		if !jwsv1.ValidID(primary) || !jwsv1.ValidID(vault) {
			return nil, invalid
		}
		if _, duplicate := vaultClients[vault]; duplicate {
			vaultClients[vault] = ""
		} else {
			vaultClients[vault] = primary
		}
	}
	return &ProjectionAuthority{
		resourceVerification: resourceVerification{store: snapshot, model: model, modelRevision: cfg.ModelRevision, modelDigest: cfg.ModelDigest},
		profile:              cfg.Profile, clientBindings: maps.Clone(cfg.ClientBindings), vaultClients: vaultClients, subjects: subjects,
		pending: cfg.PendingIntents, published: cfg.Published, projectInventory: cfg.ProjectInventory, humanProjection: cfg.HumanProjection,
	}, nil
}

// ReadCandidate returns the exact WAL-confirmed scope for a live registration
// and IAM decision. Nil with nil error is an authoritative denial.
func (a *ProjectionAuthority) ReadCandidate(ctx context.Context, input ProjectionCandidateRequest) (*ProjectionCandidate, error) {
	return a.readCandidate(ctx, input, nil)
}

func (a *ProjectionAuthority) readCandidate(ctx context.Context, input ProjectionCandidateRequest,
	firstIntent projectionIntentReader,
) (*ProjectionCandidate, error) {
	if a == nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	request, valid := input.grantSelector()
	if !valid || input.InstallationID != a.profile.InstallationID || input.ProfileDigest != a.profile.VaultProfileDigest {
		return nil, vaultkv.ErrInvalid
	}
	if _, known := a.vaultClients[input.Scope.ClientID]; !known {
		return nil, nil
	}
	scope, err := a.readScope(ctx, request, firstIntent)
	if firstIntent != nil && ctx.Err() == nil && errors.Is(err, store.ErrVaultHumanProjectionScopeNotEnrolled) {
		return nil, err
	}
	if err != nil {
		return projectionCandidateFailure(ctx, err)
	}
	if err := a.checkModel(ctx, scope); err != nil {
		return projectionCandidateFailure(ctx, err)
	}
	for _, question := range scope.Authorizations {
		allowed, err := a.subjects.CheckSubject(ctx, scope.SubjectID, question.Object, question.Relation)
		if err != nil || ctx.Err() != nil {
			return nil, vaultkv.ErrUnavailable
		}
		if !allowed {
			return nil, nil
		}
	}

	// A mutation may close, a Config head may move, or a target may disappear
	// while IAM is being read. Reconfirm the exact scope before returning it.
	current, err := a.readScope(ctx, request, nil)
	if err != nil {
		return projectionCandidateFailure(ctx, err)
	}
	candidate := projectionCandidateFromScope(scope)
	if projectionCandidateFromScope(current) != candidate || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	return &candidate, nil
}

func (a *ProjectionAuthority) humanProjectionIntentReader(enrollment ProjectionIntentEnrollment) projectionIntentReader {
	// The same pointer must serve both contracts. Each separate source keeps
	// its own admission and WAL confirmation.
	source, ok := a.humanProjection.(humanProjectionIntentStore)
	if !ok || reflect.ValueOf(source).Kind() != reflect.Pointer || source != a.store {
		return nil
	}
	scope := humanProjectionStoreScope(enrollment)
	return func(ctx context.Context, address store.Address, kind, itemID, intentID string) (store.VaultGrantIntent, error) {
		if address != scope.Address {
			return store.VaultGrantIntent{}, vaultkv.ErrUnavailable
		}
		return source.ReadVaultHumanProjectionGrantIntent(ctx, enrollment.PrimaryClientID, scope, kind, itemID, intentID)
	}
}

func projectionCandidateFailure(ctx context.Context, err error) (*ProjectionCandidate, error) {
	if ctx.Err() == nil && (errors.Is(err, vaultkv.ErrPermissionDenied) ||
		errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrVaultVersionConflict)) {
		return nil, nil
	}
	return nil, vaultkv.ErrUnavailable
}

func (q ProjectionCandidateRequest) grantSelector() (vaultkv.GrantRequest, bool) {
	s := q.Scope
	version, number := protectedVersion(s.ResourceVersion)
	operation := scopeOperation(s.Purpose)
	if !jwsv1.ValidID(q.InstallationID) || !sha256Tag.MatchString(q.ProfileDigest) || !jwsv1.ValidJTI(q.AttemptID) ||
		!jwsv1.ValidID(s.AccountID) || !jwsv1.ValidID(s.ProjectID) || !jwsv1.ValidApplicationID(s.ApplicationID) ||
		!jwsv1.ValidEnvironmentID(s.EnvironmentID) || !vaultinput.ValidItemID(s.Kind, s.ResourceID) ||
		!validScopeIdentity(s.SubjectID, s.ClientID) || !number || version <= 0 || operation == "" {
		return vaultkv.GrantRequest{}, false
	}
	request := vaultkv.GrantRequest{
		Access: vaultkv.Access{Actor: access.Actor{SubjectID: s.SubjectID, ClientID: s.ClientID}, RPC: s.RPC, IntentID: s.IntentID},
		Target: vaultkv.Target{AccountID: s.AccountID, ProjectID: s.ProjectID, ApplicationID: s.ApplicationID,
			EnvironmentID: s.EnvironmentID, Kind: vaultkv.Kind(s.Kind), ResourceID: s.ResourceID, Version: version},
		Endpoint: vaultkv.Endpoint{AuthMode: vaultkv.AuthProtectedOAuth}, AttemptID: q.AttemptID, Purpose: s.Purpose, Operation: operation,
	}
	if isScopeMutation(s.Purpose) {
		mutation, known := scopeMutations[s.RPC]
		return request, known && mutation.Kind == request.Target.Kind && ids.IsValid(s.IntentID, "ior")
	}
	_, valid := scopeAuthorizations(request)
	return request, valid
}

func (a *ProjectionAuthority) readScope(ctx context.Context, request vaultkv.GrantRequest, readIntent projectionIntentReader) (Scope, error) {
	target := request.Target
	address := store.Address{AccountID: target.AccountID, ProjectID: target.ProjectID,
		ApplicationID: target.ApplicationID, EnvironmentID: target.EnvironmentID}
	var source string
	var err error
	if isScopeMutation(request.Purpose) {
		if readIntent == nil {
			readIntent = a.store.ReadVaultGrantIntent
		}
		source, err = a.readCandidateIntent(ctx, &request, address, readIntent)
	} else {
		source, err = a.readCandidateItem(ctx, &request, address)
	}
	if ctx.Err() != nil {
		return Scope{}, vaultkv.ErrUnavailable
	}
	if err != nil {
		return Scope{}, err
	}
	parsed, valid := projectionRegistrationSource(source)
	if !valid {
		return Scope{}, vaultkv.ErrUnavailable
	}
	request.Access.RegistrationSourceVersion = parsed
	return deriveScope(request, a.profile)
}

func projectionRegistrationSource(source string) (time.Time, bool) {
	return registrationversion.Parse(source)
}

func (a *ProjectionAuthority) readCandidateItem(ctx context.Context, request *vaultkv.GrantRequest, address store.Address) (string, error) {
	target := request.Target
	version := target.Version
	if request.Access.RPC == ioriv1.ConfigService_Get_FullMethodName {
		version = 0
	}
	item, err := a.store.ReadVaultGrantItem(ctx, address, string(target.Kind), target.ResourceID, version)
	if err != nil {
		return "", err
	}
	if item == nil || item.Address != address || item.Kind != string(target.Kind) || item.ID != target.ResourceID {
		return "", vaultkv.ErrUnavailable
	}
	if item.DeletedAt != nil || item.Version != target.Version {
		return "", vaultkv.ErrPermissionDenied
	}
	request.Target, request.Path = projectionVaultTarget(item.Address, item.Kind, item.ID, item.Version), item.Path
	return item.SourceVersion, nil
}

func (a *ProjectionAuthority) readCandidateIntent(ctx context.Context, request *vaultkv.GrantRequest, address store.Address,
	readIntent projectionIntentReader,
) (string, error) {
	target, actor := request.Target, request.Access.Actor
	fact, err := readIntent(ctx, address, string(target.Kind), target.ResourceID, request.Access.IntentID)
	if err != nil {
		return "", err
	}
	if fact.State == store.VaultIntentCommitted || fact.State == store.VaultIntentClosed {
		return "", vaultkv.ErrPermissionDenied
	}
	pending := fact.Pending
	if fact.State != store.VaultIntentPending || pending == nil || pending.State != fact.State ||
		pending.Address != address || pending.Kind != string(target.Kind) || pending.ItemID != target.ResourceID ||
		pending.ID != request.Access.IntentID {
		return "", vaultkv.ErrUnavailable
	}
	mutation := scopeMutations[request.Access.RPC]
	kind, _, _ := strings.Cut(actor.SubjectID, ":")
	client := a.clientBindings[pending.Actor.ClientID]
	if pending.Action != mutation.Action || pending.Version != target.Version || pending.OwnerAccountID != address.AccountID ||
		pending.Actor.SubjectID != actor.SubjectID || pending.Actor.SubjectKind != kind || client != actor.ClientID {
		return "", vaultkv.ErrPermissionDenied
	}
	marker, err := vaultkv.MarkerName(pending.Nonce)
	if err != nil {
		return "", vaultkv.ErrUnavailable
	}
	request.Target = projectionVaultTarget(pending.Address, pending.Kind, pending.ItemID, pending.Version)
	if pending.Action == "delete" {
		request.Target.RetireOperationID = pending.ID
	}
	request.Access.Actor = access.Actor{SubjectID: pending.Actor.SubjectID, ClientID: client}
	request.Access.IntentID, request.Access.ExpectedVersion = pending.ID, pending.ExpectedVersion
	request.Path, request.MarkerDigest = pending.Path, taggedSHA256([]byte(marker))
	return fact.RegistrationSourceVersion, nil
}

func projectionVaultTarget(address store.Address, kind, id string, version int64) vaultkv.Target {
	return vaultkv.Target{AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID,
		EnvironmentID: address.EnvironmentID, Kind: vaultkv.Kind(kind), ResourceID: id, Version: version}
}

func projectionCandidateFromScope(scope Scope) ProjectionCandidate {
	return ProjectionCandidate{
		Scope: ProjectionCandidateSelector{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID,
			EnvironmentID: scope.EnvironmentID, Kind: scope.Kind, ResourceID: scope.ResourceID, ResourceVersion: scope.Version,
			RPC: scope.RPC, Purpose: scope.Purpose, SubjectID: scope.SubjectID, ClientID: scope.ClientID, IntentID: scope.IntentID},
		Operation: scope.Operation, VaultPath: scope.VaultPath, ACL: scope.ACL, ACLDigest: scope.ACLDigest,
		ScopeDigest: scope.RoleDigest, Role: scope.Role, Policy: scope.Policy, ExpectedVersion: scope.ExpectedVersion,
		RegistrationSourceVersion: scope.RegistrationSourceVersion, MarkerDigest: scope.MarkerDigest,
	}
}
