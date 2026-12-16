// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"cmp"
	"context"
	"strings"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

// HumanProjectionEnrollment pins the two participants and the OAuth client
// of an installation. Projects and subjects are discovered from reservations.
type HumanProjectionEnrollment struct {
	CallerURI       string `json:"callerUri"`
	ProofCallerURI  string `json:"proofCallerUri"`
	PrimaryClientID string `json:"primaryClientId"`
}

type HumanProjectionRequest struct {
	InstallationID string                      `json:"installationId"`
	ProfileDigest  string                      `json:"profileDigest"`
	AttemptID      string                      `json:"attemptId"`
	After          *ProjectionIntentEnrollment `json:"after,omitempty"`
}

// HumanProjectionPage contains retained scope hints. Each candidate for a
// listed scope still requires an independent current authorization.
type HumanProjectionPage struct {
	Enrollments []ProjectionIntentEnrollment `json:"enrollments"`
	Next        *ProjectionIntentEnrollment  `json:"next,omitempty"`
}

type HumanProjectionSource interface {
	ReadHumanProjectionPage(context.Context, HumanProjectionRequest) (*HumanProjectionPage, error)
}

type HumanProjectionStore interface {
	ReadVaultHumanProjectionPage(context.Context, string, *store.VaultHumanProjectionScope) (store.VaultHumanProjectionPage, error)
	ReadVaultHumanProjectionScope(context.Context, string, store.VaultHumanProjectionScope) (bool, error)
}

func (r HumanProjectionRequest) valid() bool {
	return jwsv1.ValidID(r.InstallationID) && sha256Tag.MatchString(r.ProfileDigest) &&
		jwsv1.ValidJTI(r.AttemptID) && (r.After == nil || validHumanProjectionScope(*r.After))
}

// Matches verifies page boundaries and the bound primary client before a
// reconciler uses or advances a metadata-only page.
func (p HumanProjectionPage) Matches(after *ProjectionIntentEnrollment, primaryClientID string) bool {
	if p.Enrollments == nil || len(p.Enrollments) > store.MaxVaultHumanProjectionPage ||
		(after != nil && (!validHumanProjectionScope(*after) || after.PrimaryClientID != primaryClientID)) {
		return false
	}
	previous := after
	for i := range p.Enrollments {
		scope := &p.Enrollments[i]
		if !validHumanProjectionScope(*scope) || scope.PrimaryClientID != primaryClientID ||
			(previous != nil && compareHumanProjectionScopes(*scope, *previous) <= 0) {
			return false
		}
		previous = scope
	}
	return p.Next == nil || len(p.Enrollments) == store.MaxVaultHumanProjectionPage && *p.Next == *previous
}

func validHumanProjectionScope(scope ProjectionIntentEnrollment) bool {
	return isHumanProjectionSubject(scope.SubjectID) && scope.Valid()
}

func isHumanProjectionSubject(subjectID string) bool {
	return strings.HasPrefix(subjectID, "user:")
}

func compareHumanProjectionScopes(a, b ProjectionIntentEnrollment) int {
	return cmp.Or(strings.Compare(a.AccountID, b.AccountID), strings.Compare(a.ProjectID, b.ProjectID),
		strings.Compare(a.ApplicationID, b.ApplicationID), strings.Compare(a.EnvironmentID, b.EnvironmentID),
		strings.Compare(a.SubjectID, b.SubjectID))
}

func humanProjectionStoreScope(scope ProjectionIntentEnrollment) store.VaultHumanProjectionScope {
	return store.VaultHumanProjectionScope{
		Address: store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID,
			ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID},
		SubjectID: scope.SubjectID,
	}
}

func humanProjectionEnrollment(scope store.VaultHumanProjectionScope, primary string) ProjectionIntentEnrollment {
	return ProjectionIntentEnrollment{
		AccountID: scope.Address.AccountID, ProjectID: scope.Address.ProjectID,
		ApplicationID: scope.Address.ApplicationID, EnvironmentID: scope.Address.EnvironmentID,
		SubjectID: scope.SubjectID, PrimaryClientID: primary,
	}
}
