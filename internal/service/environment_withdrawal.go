// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/envwithdrawal"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type EnvironmentWithdrawalRepository interface {
	ReadEnvironmentDeletionIntent(context.Context, store.Address) (*store.EnvironmentDeletionIntent, error)
	PrepareEnvironmentDeletion(context.Context, store.EnvironmentDeletionIntent) (*store.EnvironmentDeletionIntent, error)
	CompleteEnvironmentDeletion(context.Context, store.EnvironmentDeletionIntent, store.ReservationRequest, time.Time) (*store.Receipt, error)
}

type EnvironmentWithdrawalConfig struct {
	Installation           string
	PermitSigningKey       ed25519.PrivateKey
	ReceiptVerificationKey ed25519.PublicKey
	Installed              *envwithdrawal.InstalledAuthority
}

type environmentWithdrawal struct {
	EnvironmentWithdrawalConfig
	repo     EnvironmentWithdrawalRepository
	verifier statusevidence.CurrentSuspensionVerifier
}

func (s *Service) WithEnvironmentWithdrawal(repo EnvironmentWithdrawalRepository, cfg EnvironmentWithdrawalConfig) (*Service, error) {
	if repo == nil || s.statuses == nil || s.reservations == nil ||
		!jwsv1.ValidID(cfg.Installation) || !cfg.validAuthority() {
		return nil, errors.New("environment withdrawal needs a scoped repository, live status and two separate authority keys")
	}
	verifier, ok := s.statuses.evidence.(statusevidence.CurrentSuspensionVerifier)
	if !ok {
		return nil, errors.New("environment withdrawal needs independent suspension verification")
	}
	cfg.PermitSigningKey = bytes.Clone(cfg.PermitSigningKey)
	cfg.ReceiptVerificationKey = bytes.Clone(cfg.ReceiptVerificationKey)
	enabled := *s
	enabled.withdrawal = &environmentWithdrawal{EnvironmentWithdrawalConfig: cfg, repo: repo, verifier: verifier}
	return &enabled, nil
}

func (c EnvironmentWithdrawalConfig) validAuthority() bool {
	if c.Installed != nil {
		return len(c.PermitSigningKey) == 0 && len(c.ReceiptVerificationKey) == 0
	}
	return len(c.PermitSigningKey) == ed25519.PrivateKeySize && len(c.ReceiptVerificationKey) == ed25519.PublicKeySize &&
		!bytes.Equal(c.PermitSigningKey.Public().(ed25519.PublicKey), c.ReceiptVerificationKey)
}

func (c EnvironmentWithdrawalConfig) signPermit(target envwithdrawal.Target, now time.Time) (string, error) {
	if c.Installed != nil {
		return c.Installed.SignPermit(target, now)
	}
	return envwithdrawal.Sign(c.PermitSigningKey, envwithdrawal.Intent, target, time.Time{}, now)
}

func (c EnvironmentWithdrawalConfig) verifyReceipt(raw string, now time.Time) (envwithdrawal.Proof, error) {
	if c.Installed != nil {
		return c.Installed.VerifyReceipt(raw, now)
	}
	return envwithdrawal.Verify(c.ReceiptVerificationKey, envwithdrawal.Receipt, raw, now)
}

func (s *Service) EnvironmentWithdrawalEnabled() bool { return s.withdrawal != nil }

func (s *Service) withdrawalTarget(ctx context.Context, appID, envID string, revision int64) (attempt, store.Address, error) {
	if s.withdrawal == nil {
		return attempt{}, store.Address{}, apierror.NotFound()
	}
	caller, err := publicMutationAttempt(ctx)
	if err == nil {
		err = authorizeEnvironmentDeletionActor(caller)
	}
	if err != nil {
		return attempt{}, store.Address{}, err
	}
	if revision < 1 || !environmentIDPattern.MatchString(envID) {
		return attempt{}, store.Address{}, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "provide the environment ID and a positive revision", "fix_input", false)
	}
	address, err := s.authorizedEnvironmentReservation(ctx, caller, appID, "v_readapplication")
	if err != nil {
		return attempt{}, store.Address{}, err
	}
	if caller.actor.AccountID != "" && caller.actor.AccountID != address.AccountID {
		return attempt{}, store.Address{}, apierror.NotFound()
	}
	address.EnvironmentID = envID
	if err := s.chargeRequest(ctx, caller, address, true); err != nil {
		return attempt{}, store.Address{}, err
	}
	return caller, address, nil
}

func (s *Service) PrepareDeletion(ctx context.Context, request *ioriv1.PrepareEnvironmentDeletionRequest) (*ioriv1.EnvironmentDeletionPreparation, error) {
	input := request.GetInput()
	revision := input.GetExpectedRevision()
	caller, address, err := s.withdrawalTarget(ctx, input.GetApplicationId(), request.GetEnvironmentId(), revision)
	if err != nil {
		return nil, err
	}
	intent, err := s.withdrawal.repo.ReadEnvironmentDeletionIntent(ctx, address)
	if err != nil {
		return nil, environmentWithdrawalError(err)
	}
	if intent == nil {
		intent, err = s.prepareWithdrawal(ctx, caller, address, revision)
		if err != nil {
			return nil, err
		}
	}
	if err := matchWithdrawalIntent(intent, caller, revision); err != nil {
		return nil, err
	}
	if err := s.checkAccess(ctx, caller, "iori_application:"+address.ApplicationID, "v_reserveenvironment", ""); err != nil {
		return nil, err
	}
	prepared := &ioriv1.EnvironmentDeletionPreparation{Environment: &ioriv1.EnvironmentAddress{
		AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID},
		Revision: revision, OperationId: intent.OperationID, Completed: intent.WithdrawnAt != nil}
	if !prepared.Completed {
		prepared.WithdrawalPermit, err = s.withdrawal.signPermit(s.withdrawal.target(intent), time.Now())
		if err != nil {
			return nil, apierror.Dependency()
		}
	}
	return prepared, nil
}

func (s *Service) prepareWithdrawal(ctx context.Context, caller attempt, address store.Address, revision int64) (*store.EnvironmentDeletionIntent, error) {
	environment, err := s.authorizedEnvironment(ctx, caller, address.EnvironmentID, writeSpec, false)
	if err != nil {
		return nil, err
	}
	if environment.Address != address || environment.NativeSourceVersion.IsZero() ||
		environment.Creator.SubjectID != caller.actor.SubjectID || environment.Creator.ClientID != caller.actor.ClientID {
		return nil, apierror.NotFound()
	}
	if err := s.checkAccess(ctx, caller, "iori_environment:"+address.EnvironmentID, readRevisionStatus, readEnvironment); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	state, err := s.readRevisionStatus(ctx, address, revision, now)
	if err != nil {
		return nil, err
	}
	if revision != assignmentRevision(state.Assignment) {
		return nil, environmentWithdrawalError(store.ErrRetirementRevision)
	}
	plan, err := s.assignmentPlanState(ctx, state.Assignment)
	if err != nil {
		return nil, err
	}
	view, err := projectRevisionStatus(state, plan, now)
	if err != nil {
		return nil, err
	}
	if view.GetResult() != "suspended" || state.Last == nil || state.Assignment.Active == nil {
		return nil, environmentWithdrawalError(store.ErrRetirementSuspend)
	}
	component := view.GetLastObservation().GetComponents()[0]
	if component.GetKind() != "worker" {
		return nil, environmentWithdrawalError(store.ErrRetirementDependencies)
	}
	active := state.Assignment.Active
	observedAt := time.Now().UTC()
	ctx, cancel := context.WithDeadline(ctx, observedAt.Add(statusevidence.SuspensionObservationWindow))
	defer cancel()
	err = s.withdrawal.verifier.VerifyCurrentSuspension(ctx, statusevidence.CurrentSuspension{
		Scope: statusevidence.Scope{Address: address, AssignmentGeneration: active.Generation, SpecRevision: revision,
			ProtectedTargetsDigest: active.TargetsDigest},
		ProtectedTargets: active.Targets, ControllerSubjectID: active.ControllerSubjectID,
		ComponentID: component.GetComponentId(), ObservedAt: observedAt, InitialWorkloadPlacement: active.InitialWorkloadPlacement,
	})
	if errors.Is(err, statusevidence.ErrCurrentWorkloadMismatch) {
		return nil, environmentWithdrawalError(store.ErrRetirementSuspend)
	}
	if err != nil || ctx.Err() != nil {
		return nil, apierror.Dependency()
	}
	if err := s.recheckPlannedEnvironment(ctx, caller, address, writeSpec, readEnvironment); err != nil {
		return nil, err
	}
	if err := s.checkAccess(ctx, caller, "iori_application:"+address.ApplicationID, "v_reserveenvironment", ""); err != nil {
		return nil, err
	}
	intent, err := s.withdrawal.repo.PrepareEnvironmentDeletion(ctx, store.EnvironmentDeletionIntent{
		Address: address, OperationID: ids.NewID("ior"), SubjectID: caller.actor.SubjectID, ClientID: caller.actor.ClientID,
		Revision: revision, Generation: active.Generation, SourceVersion: environment.NativeSourceVersion,
		StatusOperationID: state.Last.OperationID,
	})
	if err != nil {
		return nil, environmentWithdrawalError(err)
	}
	return intent, nil
}

func (s *Service) CompleteDeletion(ctx context.Context, request *ioriv1.CompleteEnvironmentDeletionRequest) (*operation.Operation, error) {
	input := request.GetInput()
	revision := input.GetExpectedRevision()
	caller, address, err := s.withdrawalTarget(ctx, input.GetApplicationId(), request.GetEnvironmentId(), revision)
	if err != nil {
		return nil, err
	}
	intent, err := s.withdrawal.repo.ReadEnvironmentDeletionIntent(ctx, address)
	if err != nil {
		return nil, environmentWithdrawalError(err)
	}
	if err := matchWithdrawalIntent(intent, caller, revision); err != nil {
		return nil, err
	}
	proof, err := s.withdrawal.verifyReceipt(input.GetWithdrawalReceipt(), time.Now())
	if err != nil || proof.Target != s.withdrawal.target(intent) || proof.WithdrawnAt.Before(intent.PreparedAt) {
		return nil, environmentWithdrawalError(store.ErrRetirementWithdrawal)
	}
	if err := s.checkAccess(ctx, caller, "iori_application:"+address.ApplicationID, "v_reserveenvironment", ""); err != nil {
		return nil, err
	}
	if !time.Now().Before(proof.Deadline) {
		return nil, environmentWithdrawalError(store.ErrRetirementWithdrawal)
	}
	id := address.EnvironmentID
	mutation := newReservation(caller, address, &id)
	receipt, err := s.withdrawal.repo.CompleteEnvironmentDeletion(ctx, *intent, mutation, proof.WithdrawnAt)
	if err != nil {
		return nil, environmentWithdrawalError(err)
	}
	return operationMessage(receipt)
}

func (w *environmentWithdrawal) target(intent *store.EnvironmentDeletionIntent) envwithdrawal.Target {
	return envwithdrawal.Target{Installation: w.Installation, ID: intent.OperationID,
		Account: intent.AccountID, Project: intent.ProjectID, Application: intent.ApplicationID,
		Environment: intent.EnvironmentID, Subject: intent.SubjectID, RegisteredAt: intent.SourceVersion,
		Revision: intent.Revision, Generation: intent.Generation}
}

func matchWithdrawalIntent(intent *store.EnvironmentDeletionIntent, caller attempt, revision int64) error {
	if intent == nil || intent.SubjectID != caller.actor.SubjectID || intent.ClientID != caller.actor.ClientID {
		return apierror.NotFound()
	}
	if intent.Revision != revision {
		return environmentWithdrawalError(store.ErrRetirementRevision)
	}
	return nil
}

func environmentWithdrawalError(err error) error {
	switch {
	case errors.Is(err, store.ErrRetirementRevision):
		return apierror.Detail(codes.Aborted, "SPEC_CONFLICT", "environment revision changed", "reread_target", false)
	case errors.Is(err, store.ErrRetirementSuspend):
		return apierror.Detail(codes.Aborted, "ENVIRONMENT_SUSPEND_REQUIRED", "stop the exact current revision and wait for verified suspension", "reread_target", true)
	case errors.Is(err, store.ErrRetirementDependencies):
		return apierror.Detail(codes.Aborted, "ENVIRONMENT_HAS_DEPENDENCIES", "only a standalone dependency-free worker environment can be deleted", "retain_environment", false)
	case errors.Is(err, store.ErrRetirementWithdrawal):
		return apierror.Detail(codes.Aborted, "ENVIRONMENT_WITHDRAWAL_REQUIRED", "exact Kaname withdrawal must be confirmed", "resume_withdrawal", true)
	default:
		return reservationError(err)
	}
}
