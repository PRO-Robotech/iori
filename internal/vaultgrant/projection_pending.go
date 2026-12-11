// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"strings"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// ProjectionIntentEnrollment limits discovery to one exact Environment,
// subject and originating API client installed for the reconciler.
type ProjectionIntentEnrollment struct {
	AccountID       string `json:"accountId"`
	ProjectID       string `json:"projectId"`
	ApplicationID   string `json:"applicationId"`
	EnvironmentID   string `json:"environmentId"`
	SubjectID       string `json:"subjectId"`
	PrimaryClientID string `json:"primaryClientId"`
}

func (s ProjectionIntentEnrollment) Valid() bool {
	return jwsv1.ValidID(s.AccountID) && jwsv1.ValidID(s.ProjectID) && jwsv1.ValidApplicationID(s.ApplicationID) &&
		jwsv1.ValidEnvironmentID(s.EnvironmentID) && validScopeIdentity(s.SubjectID, s.PrimaryClientID)
}

// PendingProjectionRequest reads the complete snapshot of one enrollment.
type PendingProjectionRequest struct {
	InstallationID string                     `json:"installationId"`
	ProfileDigest  string                     `json:"profileDigest"`
	AttemptID      string                     `json:"attemptId"`
	Scope          ProjectionIntentEnrollment `json:"scope"`
}

func (q PendingProjectionRequest) valid() bool {
	return jwsv1.ValidID(q.InstallationID) && sha256Tag.MatchString(q.ProfileDigest) && jwsv1.ValidJTI(q.AttemptID) && q.Scope.Valid()
}

// MatchesCandidates accepts only the complete response representation, with a
// write and recover pair per intent. Each selector still needs ReadCandidate.
func (q PendingProjectionRequest) MatchesCandidates(selectors []ProjectionCandidateSelector) bool {
	if !q.valid() || selectors == nil || len(selectors)%2 != 0 || len(selectors) > 2*store.MaxPendingVaultProjectionIntents {
		return false
	}
	scope := q.Scope
	previous := ""
	for i := 0; i < len(selectors); i += 2 {
		write, recovery := selectors[i], selectors[i+1]
		if write.AccountID != scope.AccountID || write.ProjectID != scope.ProjectID ||
			write.ApplicationID != scope.ApplicationID || write.EnvironmentID != scope.EnvironmentID ||
			write.SubjectID != scope.SubjectID || write.Purpose != vaultkv.PurposeWrite || recovery.Purpose != vaultkv.PurposeRecover ||
			write.IntentID <= previous {
			return false
		}
		input := ProjectionCandidateRequest{InstallationID: q.InstallationID, ProfileDigest: q.ProfileDigest, AttemptID: q.AttemptID, Scope: write}
		if _, ok := input.grantSelector(); !ok {
			return false
		}
		recovery.Purpose = write.Purpose
		if write != recovery {
			return false
		}
		previous = write.IntentID
	}
	return true
}

// PendingProjectionSource is used by the reconciler for discovery. The proof
// owner continues to use the exact candidate interface.
type PendingProjectionSource interface {
	ReadPendingCandidates(context.Context, PendingProjectionRequest) ([]ProjectionCandidateSelector, error)
}

type PendingProjectionStore interface {
	ReadVaultPendingProjectionIntents(context.Context, store.Address, store.Creator) ([]store.VaultPendingProjectionIntent, error)
}

func (a *ProjectionAuthority) readPendingCandidates(ctx context.Context, query PendingProjectionRequest) ([]ProjectionCandidateSelector, error) {
	if !query.valid() || query.InstallationID != a.profile.InstallationID || query.ProfileDigest != a.profile.VaultProfileDigest {
		return nil, vaultkv.ErrInvalid
	}
	scope := query.Scope
	if !protectedDependencies(a.pending) || a.clientBindings[scope.PrimaryClientID] == "" || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	address := store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}
	kind, _, _ := strings.Cut(scope.SubjectID, ":")
	actor := store.Creator{SubjectID: scope.SubjectID, SubjectKind: kind, ClientID: scope.PrimaryClientID}
	pending, err := a.pending.ReadVaultPendingProjectionIntents(ctx, address, actor)
	if err != nil || ctx.Err() != nil || pending == nil || len(pending) > store.MaxPendingVaultProjectionIntents {
		return nil, vaultkv.ErrUnavailable
	}
	selectors := make([]ProjectionCandidateSelector, 0, 2*len(pending))
	for _, intent := range pending {
		if intent.Address != address || intent.Actor != actor {
			return nil, vaultkv.ErrUnavailable
		}
		selector := ProjectionCandidateSelector{
			AccountID: intent.Address.AccountID, ProjectID: intent.Address.ProjectID,
			ApplicationID: intent.Address.ApplicationID, EnvironmentID: intent.Address.EnvironmentID,
			Kind: intent.Kind, ResourceID: intent.ItemID, ResourceVersion: decimal(intent.Version),
			RPC: pendingMutationRPC(vaultkv.Kind(intent.Kind), intent.Action), SubjectID: intent.Actor.SubjectID,
			ClientID: a.clientBindings[intent.Actor.ClientID], IntentID: intent.IntentID, Purpose: vaultkv.PurposeWrite,
		}
		selectors = append(selectors, selector)
		selector.Purpose = vaultkv.PurposeRecover
		selectors = append(selectors, selector)
	}
	if !query.MatchesCandidates(selectors) || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	return selectors, nil
}

func pendingMutationRPC(kind vaultkv.Kind, action string) string {
	for rpc, mutation := range scopeMutations {
		if mutation.Kind == kind && mutation.Action == action {
			return rpc
		}
	}
	return ""
}
