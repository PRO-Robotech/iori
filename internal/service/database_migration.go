// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// DatabaseMigrationAuthority is confined to an accepted Job declaration. The
// public caller cannot supply a database address, login or Kubernetes object.
type DatabaseMigrationAuthority interface {
	Preview(context.Context, access.Actor, store.Address) (*ioriv1.DatabaseMigrationPreview, error)
	Approve(context.Context, access.Actor, store.Address, string, string) (*ioriv1.DatabaseMigrationApproval, error)
}

func (s *Service) WithDatabaseMigration(authority DatabaseMigrationAuthority) (*Service, error) {
	if s.databaseOrderStatus == nil || authority == nil {
		return nil, errors.New("migration approval requires the installed database and Job authorities")
	}
	enabled := *s
	enabled.databaseMigration = authority
	return &enabled, nil
}

// ReadMigrationDatabaseBasis supplies just the current immutable order selector
// to the installed migration verifier. It grants no access to the database.
func (s *Service) ReadMigrationDatabaseBasis(ctx context.Context, address store.Address, requestID string) (DatabaseOrderStatusBasis, error) {
	if s.databaseOrderStatus == nil || !databaseidentity.ValidRequestID(requestID) {
		return DatabaseOrderStatusBasis{}, apierror.Dependency()
	}
	basis, err := s.databaseStatusBasis(ctx, address, requestID)
	if err != nil {
		return DatabaseOrderStatusBasis{}, err
	}
	if basis.AssignmentGeneration <= 0 || basis.ControllerSubjectID == "" || basis.Address != address {
		return DatabaseOrderStatusBasis{}, apierror.Dependency()
	}
	return basis, nil
}

func (s *Service) authorizeMigration(ctx context.Context, caller attempt, id string, mutation bool) (store.Address, error) {
	var empty store.Address
	user, human := strings.CutPrefix(caller.actor.SubjectID, "user:")
	if !human || !ids.IsValid(user, "usr") || caller.actor.InstallationController {
		return empty, apierror.Forbidden()
	}
	if !time.Now().Before(caller.actor.ExpiresAt) {
		return empty, apierror.Authentication()
	}
	env, err := s.authorizedEnvironment(ctx, caller, id, writeSpec, true)
	if err != nil {
		return empty, err
	}
	if env.Address.AccountID != caller.ownerAccount(env.Address.AccountID) || env.Address.EnvironmentID != id {
		return empty, apierror.NotFound()
	}
	if err := s.chargeRequest(ctx, caller, env.Address, mutation); err != nil {
		return empty, err
	}
	if s.databaseMigration == nil {
		return empty, apierror.Detail(codes.FailedPrecondition, "MIGRATION_UNAVAILABLE",
			"database migration approval is not configured for this installation", "contact_operator", false)
	}
	return env.Address, nil
}

func (s *Service) PreviewDatabaseMigration(ctx context.Context, req *ioriv1.PreviewDatabaseMigrationRequest) (*ioriv1.DatabaseMigrationPreview, error) {
	caller, err := publicAttempt(ctx)
	if err != nil {
		return nil, err
	}
	address, err := s.authorizeMigration(ctx, caller, req.GetEnvironmentId(), false)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithDeadline(ctx, caller.actor.ExpiresAt)
	defer cancel()
	result, previewErr := s.databaseMigration.Preview(ctx, caller.actor, address)
	if err := s.recheckPlannedEnvironment(ctx, caller, address, writeSpec, readEnvironment); err != nil {
		return nil, err
	}
	if previewErr != nil {
		return nil, previewErr
	}
	if ctx.Err() != nil || result.GetEnvironmentId() != address.EnvironmentID || !sha256DigestPattern.MatchString(result.GetTargetDigest()) {
		return nil, apierror.Dependency()
	}
	return result, nil
}

func (s *Service) ApproveDatabaseMigration(ctx context.Context, req *ioriv1.ApproveDatabaseMigrationRequest) (*ioriv1.DatabaseMigrationApproval, error) {
	caller, err := publicMutationAttempt(ctx)
	if err != nil {
		return nil, err
	}
	input := req.GetInput()
	digest, decision := input.GetTargetDigest(), input.GetDecisionId()
	if !sha256DigestPattern.MatchString(digest) {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/targetDigest", "FORMAT", "provide the exact migration preview digest")
	}
	if !jwsv1.ValidJTI(decision) || caller.idempotencyKey != decision {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/decisionId", "FORMAT", "use the same lowercase UUID v4 for decisionId and Idempotency-Key")
	}
	address, err := s.authorizeMigration(ctx, caller, req.GetEnvironmentId(), true)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithDeadline(ctx, caller.actor.ExpiresAt)
	defer cancel()
	result, approvalErr := s.databaseMigration.Approve(ctx, caller.actor, address, digest, decision)
	if err := s.recheckPlannedEnvironment(ctx, caller, address, writeSpec, readEnvironment); err != nil {
		return nil, err
	}
	if approvalErr != nil {
		return nil, approvalErr
	}
	if ctx.Err() != nil || result.GetEnvironmentId() != address.EnvironmentID || result.GetTargetDigest() != digest || result.GetDecisionId() != decision {
		return nil, apierror.Dependency()
	}
	return result, nil
}
