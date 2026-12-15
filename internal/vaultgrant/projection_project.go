// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"slices"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// ProjectProjectionScope limits Environment discovery to one installed
// Account, Project, subject and originating API client.
type ProjectProjectionScope struct {
	AccountID       string `json:"accountId"`
	ProjectID       string `json:"projectId"`
	SubjectID       string `json:"subjectId"`
	PrimaryClientID string `json:"primaryClientId"`
}

func (s ProjectProjectionScope) Valid() bool {
	return jwsv1.ValidID(s.AccountID) && jwsv1.ValidID(s.ProjectID) && validScopeIdentity(s.SubjectID, s.PrimaryClientID)
}

// ProjectProjectionEnrollment assigns one exact scope to a reconciler's mTLS identity.
type ProjectProjectionEnrollment struct {
	Scope     ProjectProjectionScope `json:"scope"`
	CallerURI string                 `json:"callerUri"`
}

type ProjectProjectionRequest struct {
	InstallationID string                 `json:"installationId"`
	ProfileDigest  string                 `json:"profileDigest"`
	AttemptID      string                 `json:"attemptId"`
	Scope          ProjectProjectionScope `json:"scope"`
}

func (q ProjectProjectionRequest) valid() bool {
	return jwsv1.ValidID(q.InstallationID) && sha256Tag.MatchString(q.ProfileDigest) && jwsv1.ValidJTI(q.AttemptID) && q.Scope.Valid()
}

// ProjectProjectionEnvironment gives the IDs and live registration versions
// needed to reconcile one Environment. The versions use UTC second precision.
type ProjectProjectionEnvironment struct {
	ApplicationID      string    `json:"applicationId"`
	EnvironmentID      string    `json:"environmentId"`
	ApplicationVersion time.Time `json:"applicationVersion"`
	EnvironmentVersion time.Time `json:"environmentVersion"`
}

// MatchesEnvironments validates the complete snapshot in Application and
// Environment ID order, including an explicitly empty snapshot.
func (q ProjectProjectionRequest) MatchesEnvironments(environments []ProjectProjectionEnvironment) bool {
	return q.valid() && validProjectProjectionEnvironments(environments)
}

func validProjectProjectionEnvironments(environments []ProjectProjectionEnvironment) bool {
	if environments == nil || len(environments) > store.MaxVaultProjectionEnvironments {
		return false
	}
	seen := make(map[string]struct{}, len(environments))
	var previous ProjectProjectionEnvironment
	for _, environment := range environments {
		if !jwsv1.ValidApplicationID(environment.ApplicationID) || !jwsv1.ValidEnvironmentID(environment.EnvironmentID) ||
			!validScopeInstant(environment.ApplicationVersion) || environment.ApplicationVersion != environment.ApplicationVersion.UTC() ||
			!validScopeInstant(environment.EnvironmentVersion) || environment.EnvironmentVersion != environment.EnvironmentVersion.UTC() ||
			environment.ApplicationID < previous.ApplicationID ||
			(environment.ApplicationID == previous.ApplicationID && (environment.EnvironmentID <= previous.EnvironmentID ||
				environment.ApplicationVersion != previous.ApplicationVersion)) {
			return false
		}
		if _, duplicate := seen[environment.EnvironmentID]; duplicate {
			return false
		}
		seen[environment.EnvironmentID] = struct{}{}
		previous = environment
	}
	return true
}

// ProjectProjectionSource reads the complete current Environment inventory of
// the exact enrolled Project.
type ProjectProjectionSource interface {
	ReadProjectEnvironments(context.Context, ProjectProjectionRequest) ([]ProjectProjectionEnvironment, error)
}

type ProjectProjectionStore interface {
	ReadVaultProjectionEnvironments(ctx context.Context, accountID, projectID string) ([]store.VaultProjectionEnvironment, error)
}

const projectRegistrationReadLimit = 4

func (a *ProjectionAuthority) readProjectEnvironments(ctx context.Context, query ProjectProjectionRequest) ([]ProjectProjectionEnvironment, error) {
	if !query.valid() || query.InstallationID != a.profile.InstallationID || query.ProfileDigest != a.profile.VaultProfileDigest {
		return nil, vaultkv.ErrInvalid
	}
	environments, err := a.readProjectSnapshot(ctx, query.Scope)
	if err != nil {
		return nil, err
	}
	registered, err := a.registeredProjectEnvironments(ctx, query.Scope, environments)
	if err != nil {
		return nil, err
	}
	// A local registration may move while the live authority is being read.
	current, err := a.readProjectSnapshot(ctx, query.Scope)
	if err != nil || !slices.Equal(environments, current) || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	return registered, nil
}

func (a *ProjectionAuthority) registeredProjectEnvironments(ctx context.Context, scope ProjectProjectionScope,
	environments []ProjectProjectionEnvironment,
) ([]ProjectProjectionEnvironment, error) {
	applications := make(map[string]*bool)
	group, registrationCtx := errgroup.WithContext(ctx)
	group.SetLimit(projectRegistrationReadLimit)
	for _, environment := range environments {
		if registrationCtx.Err() != nil {
			break
		}
		if applications[environment.ApplicationID] != nil {
			continue
		}
		registered := new(bool)
		applications[environment.ApplicationID] = registered
		group.Go(func() error {
			var err error
			*registered, err = a.observeProjectionApplication(registrationCtx, scope.environmentAddress(environment), environment.ApplicationVersion)
			return err
		})
	}
	if group.Wait() != nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}

	// A known absent Application excludes its descendants. An unresolved
	// registration anywhere in the remaining scope invalidates the snapshot.
	registered := make([]bool, len(environments))
	group, registrationCtx = errgroup.WithContext(ctx)
	group.SetLimit(projectRegistrationReadLimit)
	for i, environment := range environments {
		if registrationCtx.Err() != nil {
			break
		}
		if !*applications[environment.ApplicationID] {
			continue
		}
		group.Go(func() error {
			var err error
			registered[i], err = a.observeProjectionEnvironment(registrationCtx, scope.environmentAddress(environment), environment.EnvironmentVersion)
			return err
		})
	}
	if group.Wait() != nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	result := make([]ProjectProjectionEnvironment, 0, len(environments))
	for i, environment := range environments {
		if registered[i] {
			result = append(result, environment)
		}
	}
	return result, nil
}

func (a *ProjectionAuthority) readProjectSnapshot(ctx context.Context, scope ProjectProjectionScope) ([]ProjectProjectionEnvironment, error) {
	if ctx.Err() != nil || !protectedDependencies(a.projectInventory) {
		return nil, vaultkv.ErrUnavailable
	}
	snapshot, err := a.projectInventory.ReadVaultProjectionEnvironments(ctx, scope.AccountID, scope.ProjectID)
	if err != nil || ctx.Err() != nil || snapshot == nil || len(snapshot) > store.MaxVaultProjectionEnvironments {
		return nil, vaultkv.ErrUnavailable
	}
	environments := make([]ProjectProjectionEnvironment, 0, len(snapshot))
	for _, environment := range snapshot {
		environments = append(environments, ProjectProjectionEnvironment{
			ApplicationID: environment.ApplicationID, EnvironmentID: environment.EnvironmentID,
			ApplicationVersion: environment.ApplicationVersion.UTC(), EnvironmentVersion: environment.EnvironmentVersion.UTC(),
		})
	}
	if !validProjectProjectionEnvironments(environments) {
		return nil, vaultkv.ErrUnavailable
	}
	return environments, nil
}

func (a *ProjectionAuthority) projectEnvironmentRegistered(ctx context.Context, scope ProjectionIntentEnrollment) (bool, error) {
	project := scope.projectScope()
	environments, err := a.readProjectSnapshot(ctx, project)
	if err != nil {
		return false, err
	}
	for _, environment := range environments {
		if environment.ApplicationID != scope.ApplicationID || environment.EnvironmentID != scope.EnvironmentID {
			continue
		}
		address := project.environmentAddress(environment)
		registered, err := a.observeProjectionApplication(ctx, address, environment.ApplicationVersion)
		if err != nil || !registered {
			return false, err
		}
		return a.observeProjectionEnvironment(ctx, address, environment.EnvironmentVersion)
	}
	return false, nil
}

func (s ProjectionIntentEnrollment) projectScope() ProjectProjectionScope {
	return ProjectProjectionScope{AccountID: s.AccountID, ProjectID: s.ProjectID, SubjectID: s.SubjectID, PrimaryClientID: s.PrimaryClientID}
}

func (s ProjectProjectionScope) environmentAddress(environment ProjectProjectionEnvironment) store.Address {
	return store.Address{AccountID: s.AccountID, ProjectID: s.ProjectID,
		ApplicationID: environment.ApplicationID, EnvironmentID: environment.EnvironmentID}
}

func (a *ProjectionAuthority) observeProjectionApplication(ctx context.Context, address store.Address, version time.Time) (bool, error) {
	address.EnvironmentID = ""
	return a.readRegistration(ctx, address, "iori_application:"+address.ApplicationID, version.Format(time.RFC3339))
}

func (a *ProjectionAuthority) observeProjectionEnvironment(ctx context.Context, address store.Address, version time.Time) (bool, error) {
	return a.readRegistration(ctx, address, "iori_environment:"+address.EnvironmentID, version.Format(time.RFC3339))
}
