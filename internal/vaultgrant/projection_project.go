// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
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
	if environments == nil || len(environments) > maxProjectProjectionEnvironments {
		return false
	}
	seen := make(map[string]struct{}, len(environments))
	var previous ProjectProjectionEnvironment
	for _, environment := range environments {
		if !environment.valid() ||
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

func (e ProjectProjectionEnvironment) valid() bool {
	return jwsv1.ValidApplicationID(e.ApplicationID) && jwsv1.ValidEnvironmentID(e.EnvironmentID) &&
		registrationversion.Valid(e.ApplicationVersion) && e.ApplicationVersion == e.ApplicationVersion.UTC() &&
		registrationversion.Valid(e.EnvironmentVersion) && e.EnvironmentVersion == e.EnvironmentVersion.UTC()
}

func projectProjectionFromStore(row store.VaultProjectionEnvironment) ProjectProjectionEnvironment {
	return ProjectProjectionEnvironment{ApplicationID: row.ApplicationID, EnvironmentID: row.EnvironmentID,
		ApplicationVersion: row.ApplicationVersion.UTC(), EnvironmentVersion: row.EnvironmentVersion.UTC()}
}

// ProjectProjectionSource reads the complete current Environment inventory of
// the exact enrolled Project.
type ProjectProjectionSource interface {
	ReadProjectEnvironments(context.Context, ProjectProjectionRequest) ([]ProjectProjectionEnvironment, error)
}

type ProjectProjectionStore interface {
	ReadVaultProjectionEnvironment(context.Context, store.Address) (store.VaultProjectionEnvironment, error)
	ReadVaultProjectionProjectEpoch(ctx context.Context, accountID, projectID string) (store.VaultProjectionProjectEpoch, error)
	ReadVaultProjectionEnvironmentPage(ctx context.Context, accountID, projectID string,
		after *store.VaultProjectionEnvironmentCursor, limit int) (store.VaultProjectionEnvironmentPage, error)
}

const projectRegistrationReadLimit = 4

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

func (a *ProjectionAuthority) projectEnvironmentRegistered(ctx context.Context, scope ProjectionIntentEnrollment) (bool, error) {
	if ctx.Err() != nil {
		return false, vaultkv.ErrUnavailable
	}
	address := store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID,
		ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}
	row, err := a.projectInventory.ReadVaultProjectionEnvironment(ctx, address)
	switch {
	case ctx.Err() != nil:
		return false, vaultkv.ErrUnavailable
	case errors.Is(err, store.ErrNotFound):
		return false, nil
	case err != nil:
		return false, vaultkv.ErrUnavailable
	}
	environment := projectProjectionFromStore(row)
	if !environment.valid() || environment.ApplicationID != address.ApplicationID || environment.EnvironmentID != address.EnvironmentID {
		return false, vaultkv.ErrUnavailable
	}
	registered, err := a.observeProjectionApplication(ctx, address, environment.ApplicationVersion)
	if err != nil || !registered {
		return false, err
	}
	return a.observeProjectionEnvironment(ctx, address, environment.EnvironmentVersion)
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
	return a.readRegistration(ctx, address, "iori_application:"+address.ApplicationID, registrationversion.Format(version))
}

func (a *ProjectionAuthority) observeProjectionEnvironment(ctx context.Context, address store.Address, version time.Time) (bool, error) {
	return a.readRegistration(ctx, address, "iori_environment:"+address.EnvironmentID, registrationversion.Format(version))
}
