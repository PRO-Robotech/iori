// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"slices"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/google/uuid"
)

func validCatalogProjects(subject string, scopes []vaultgrant.ProjectProjectionScope) bool {
	seen := make(map[vaultgrant.RoleProject]struct{}, len(scopes))
	for _, scope := range scopes {
		project := vaultgrant.RoleProject{AccountID: scope.AccountID, ProjectID: scope.ProjectID}
		if _, duplicate := seen[project]; duplicate || !scope.Valid() || scope.SubjectID != subject {
			return false
		}
		seen[project] = struct{}{}
	}
	return true
}

func (s *CatalogSource) readProjectEnrollments(ctx context.Context, key ProjectionKey, scopes []vaultgrant.ProjectProjectionScope,
) ([]vaultgrant.ProjectionIntentEnrollment, [][]vaultgrant.ProjectProjectionEnvironment, error) {
	var enrollments []vaultgrant.ProjectionIntentEnrollment
	snapshots := make([][]vaultgrant.ProjectProjectionEnvironment, len(scopes))
	for i, scope := range scopes {
		environments, err := s.readProject(ctx, key, scope)
		if err != nil {
			return nil, nil, err
		}
		snapshots[i] = slices.Clone(environments)
		for _, environment := range environments {
			enrollments = append(enrollments, vaultgrant.ProjectionIntentEnrollment{
				AccountID: scope.AccountID, ProjectID: scope.ProjectID, SubjectID: scope.SubjectID, PrimaryClientID: scope.PrimaryClientID,
				ApplicationID: environment.ApplicationID, EnvironmentID: environment.EnvironmentID,
			})
		}
	}
	return enrollments, snapshots, nil
}

func (s *CatalogSource) readProject(ctx context.Context, key ProjectionKey, scope vaultgrant.ProjectProjectionScope) ([]vaultgrant.ProjectProjectionEnvironment, error) {
	challenge, err := uuid.NewRandom()
	if err != nil {
		return nil, ErrProjectionUnavailable
	}
	query := vaultgrant.ProjectProjectionRequest{InstallationID: key.InstallationID, ProfileDigest: key.ProfileDigest,
		AttemptID: challenge.String(), Scope: scope}
	environments, err := s.projects.ReadProjectEnvironments(ctx, query)
	if err != nil || ctx.Err() != nil || !query.MatchesEnvironments(environments) {
		return nil, ErrProjectionUnavailable
	}
	return environments, nil
}
