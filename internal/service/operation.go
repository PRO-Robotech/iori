// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"strings"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type Operations struct {
	operation.UnimplementedOperationServiceServer
	deployment *Service
	private    bool
}

func (s *Service) Operations() *Operations { return &Operations{deployment: s} }

// Operations shares the exact authenticator's authority with controller calls.
func (c *Controller) Operations() *Operations {
	return &Operations{deployment: c.service, private: true}
}

func (o *Operations) Get(ctx context.Context, request *operation.GetOperationRequest) (*operation.Operation, error) {
	return o.get(ctx, request.GetOperationId())
}

func (o *Operations) Cancel(ctx context.Context, request *operation.CancelOperationRequest) (*operation.Operation, error) {
	if _, err := o.get(ctx, request.GetOperationId()); err != nil {
		return nil, err
	}
	return nil, apierror.Detail(codes.FailedPrecondition, "OPERATION_TERMINAL",
		"operation is already complete", "reread_target", false)
}

func (o *Operations) get(ctx context.Context, id string) (*operation.Operation, error) {
	var caller attempt
	var subject string
	var err error
	if o.private {
		caller, subject, err = privateControllerAttempt(ctx)
	} else {
		caller, err = publicAttempt(ctx)
	}
	if err != nil {
		return nil, err
	}
	if !ids.IsValid(id, "ior") {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/operationId", "FORMAT", "invalid operation ID")
	}
	repo := o.deployment.repo
	scope, err := repo.LocateReceipt(ctx, id)
	if err != nil {
		return nil, storageError(err)
	}
	if scope == nil || scope.SubjectID != caller.actor.SubjectID || scope.Audience != caller.surface ||
		scope.OwnerAccountID != caller.ownerAccount(scope.Address.AccountID) {
		return nil, apierror.NotFound()
	}
	if o.private {
		receipt, err := o.privateReceipt(ctx, caller, subject, scope)
		if err != nil {
			return nil, err
		}
		if o.deployment.requestQuota != nil {
			if err := o.deployment.chargeRequest(ctx, caller, scope.Address, false); err != nil {
				return nil, err
			}
			// Quota confirmation is an independent roundtrip. Verify that the
			// controller still owns the private receipt after it completes.
			receipt, err = o.privateReceipt(ctx, caller, subject, scope)
			if err != nil {
				return nil, err
			}
		}
		return operationMessage(receipt)
	}
	if scope.VaultKind != "" {
		return o.deployment.getVaultOperation(ctx, caller, scope)
	}
	if err := o.authorizeReceipt(ctx, caller, scope); err != nil {
		return nil, err
	}
	if err := o.deployment.chargeRequest(ctx, caller, scope.Address, false); err != nil {
		return nil, err
	}
	receipt, err := repo.GetReceipt(ctx, id)
	if err != nil {
		return nil, storageError(err)
	}
	if receipt == nil || receipt.SubjectID != scope.SubjectID || receipt.Address != scope.Address ||
		receipt.RPC != scope.RPC || receipt.OwnerAccountID != scope.OwnerAccountID ||
		(receipt.RecoveryProfile != "" && receipt.ClientID != caller.actor.ClientID) {
		return nil, apierror.NotFound()
	}
	return operationMessage(receipt)
}

func (o *Operations) privateReceipt(ctx context.Context, caller attempt, subject string, scope *store.ReceiptScope) (*store.Receipt, error) {
	s := o.deployment
	var read func(context.Context, store.Address, string, string, string) (*store.Receipt, error)
	var relation string
	switch {
	case scope.RPC == store.ReportAssignmentBarrierRPC && s.barriers != nil:
		read, relation = s.barriers.repo.GetBarrierReceipt, reportAssignmentBarrier
	case scope.RPC == store.ReportStatusRPC && s.statuses != nil:
		read, relation = s.statuses.repo.GetStatusReceipt, reportStatusRelation
	default:
		return nil, apierror.NotFound()
	}
	address, err := s.authorizedReportAddress(ctx, caller, scope.Address.EnvironmentID, relation)
	if err != nil {
		return nil, err
	}
	if address != scope.Address {
		return nil, apierror.NotFound()
	}
	if err := s.checkControllerReportAccess(ctx, caller, address, relation); err != nil {
		return nil, err
	}
	receipt, err := read(ctx, address, scope.ID, subject, scope.OwnerAccountID)
	if err != nil {
		return nil, storageError(err)
	}
	if receipt == nil || receipt.Address != address || receipt.ID != scope.ID || receipt.RPC != scope.RPC ||
		receipt.SubjectID != caller.actor.SubjectID || receipt.OwnerAccountID != scope.OwnerAccountID {
		return nil, apierror.NotFound()
	}
	return receipt, nil
}

func (o *Operations) authorizeReceipt(ctx context.Context, caller attempt, scope *store.ReceiptScope) error {
	s := o.deployment
	expected := scope.Address
	if scope.RPC != store.ReplaceSpecRPC && scope.RPC != store.AssignControllerRPC && s.reservations == nil {
		return apierror.NotFound()
	}
	switch scope.RPC {
	case store.ReplaceSpecRPC:
		env, err := s.authorizedEnvironment(ctx, caller, expected.EnvironmentID, writeSpec, false)
		if err != nil {
			return err
		}
		if env.Address == expected {
			return nil
		}
	case store.AssignControllerRPC:
		if !s.AssignmentsEnabled() {
			return apierror.NotFound()
		}
		env, err := s.authorizedEnvironment(ctx, caller, expected.EnvironmentID, assignController, false)
		if err != nil {
			return err
		}
		if env.Address == expected {
			return nil
		}
	case store.CreateApplicationRPC:
		project, err := s.authorizedProjectReservation(ctx, caller, expected.ProjectID, "")
		if err != nil {
			return err
		}
		if project.AccountID == expected.AccountID {
			return nil
		}
	case store.CreateEnvironmentRPC, store.DeleteEnvironmentRPC:
		if scope.RPC == store.DeleteEnvironmentRPC && scope.ClientID != caller.actor.ClientID {
			return apierror.NotFound()
		}
		app, err := s.authorizedEnvironmentReservation(ctx, caller, expected.ApplicationID, "")
		if err != nil {
			return err
		}
		expected.EnvironmentID = ""
		if app == expected {
			return nil
		}
	case store.EnrollWorkloadIdentityRPC:
		if !s.WorkloadEnrollmentEnabled() {
			return apierror.NotFound()
		}
		row, err := s.authorizeWorkloadEnrollment(ctx, caller, expected.ApplicationID)
		if err != nil {
			return err
		}
		if row.Address == expected {
			return nil
		}
	case store.ConfirmApplicationRPC, store.ConfirmEnvironmentRPC:
		cfg := s.confirmation
		if cfg == nil {
			return apierror.NotFound()
		}
		id := expected.ApplicationID
		if scope.RPC == store.ConfirmEnvironmentRPC {
			id = expected.EnvironmentID
		}
		row, err := cfg.repo.GetRegistration(ctx, scope.RPC, id)
		if err != nil {
			return storageError(err)
		}
		if row.Address != expected || !row.Confirmed || !row.ParentConfirmed {
			return apierror.NotFound()
		}
		if !row.NativeSourceVersion.IsZero() {
			if err := s.authorizeNativeConfirmation(ctx, caller, scope.RPC, row); err != nil {
				return err
			}
			query := cfg.nativeRegistrationQuery(caller, scope.RPC, row, row.NativeSourceVersion)
			if err := registrationReadError(cfg.checkRegistry(ctx, query), true); err != nil {
				return err
			}
			return s.authorizeNativeConfirmation(ctx, caller, scope.RPC, row)
		}
		row, _, err = s.authorizeConfirmation(ctx, caller, scope.RPC, id)
		if err != nil {
			return err
		}
		if row.Address == expected && row.Confirmed && (scope.RPC == store.ConfirmApplicationRPC || row.ParentConfirmed) {
			query, _ := registrationQuery(scope.RPC, row, cfg.config.ModelRevision, cfg.config.ModelDigest, caller.requestID)
			return registrationReadError(cfg.checkRegistry(ctx, query), true)
		}
	}
	return apierror.NotFound()
}

func operationMessage(receipt *store.Receipt) (*operation.Operation, error) {
	if receipt == nil {
		return nil, apierror.Internal()
	}
	at := timestamppb.New(receipt.CommittedAt)
	address := receipt.Address
	environment := &ioriv1.EnvironmentAddress{
		AccountId: address.AccountID, ProjectId: address.ProjectID,
		ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID,
	}
	var result proto.Message
	var description string
	switch receipt.RPC {
	case store.ReplaceSpecRPC:
		description = "Replace environment specification"
		result = &ioriv1.ReplaceSpecReceipt{
			Address: environment, CommittedAt: at, Revision: receipt.Revision, Result: receipt.Result,
		}
	case store.AssignControllerRPC:
		if receipt.AssignmentGeneration <= 0 || receipt.Result != store.ResultRequested {
			return nil, apierror.Dependency()
		}
		description = "Request controller assignment"
		result = &ioriv1.AssignmentReceipt{
			Address: environment, CommittedAt: at, Generation: receipt.AssignmentGeneration, Result: receipt.Result,
		}
	case store.ReportAssignmentBarrierRPC:
		if receipt.AssignmentGeneration <= 0 || receipt.Result != store.ResultActivated {
			return nil, apierror.Dependency()
		}
		description = "Activate controller assignment"
		result = &ioriv1.BarrierReceipt{
			Address: environment, CommittedAt: at, AssignmentGeneration: receipt.AssignmentGeneration, Result: receipt.Result,
		}
	case store.ReportStatusRPC:
		if receipt.AssignmentGeneration <= 0 || receipt.Revision <= 0 || receipt.StatusSequence <= 0 ||
			(receipt.Result != store.ResultAccepted && receipt.Result != store.ResultAcceptedHistory) {
			return nil, apierror.Dependency()
		}
		description = "Record controller status observation"
		result = &ioriv1.StatusReceipt{
			Address: environment, CommittedAt: at, AssignmentGeneration: receipt.AssignmentGeneration,
			SpecRevision: receipt.Revision, Sequence: receipt.StatusSequence, Result: receipt.Result,
		}
	case store.CreateApplicationRPC:
		description = "Reserve application"
		app := &ioriv1.ApplicationReservationReceipt{
			CommittedAt: at, InitialEnvironment: environment,
			Application: &ioriv1.ApplicationAddress{
				AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID,
			},
		}
		if receipt.RecoveryProfile != "" {
			app.RecoveryProfile = proto.String(receipt.RecoveryProfile)
		}
		result = app
	case store.CreateEnvironmentRPC:
		description = "Reserve environment"
		env := &ioriv1.EnvironmentReservationReceipt{CommittedAt: at, Environment: environment}
		if receipt.RecoveryProfile != "" {
			env.RecoveryProfile = proto.String(receipt.RecoveryProfile)
		}
		result = env
	case store.DeleteEnvironmentRPC:
		var revision *int64
		switch {
		case receipt.Result == store.ResultDiscarded && receipt.Revision == 0:
			description = "Delete environment reservation"
		case receipt.Result == store.ResultRetired && receipt.Revision > 0:
			description = "Delete stopped environment"
			revision = proto.Int64(receipt.Revision)
		default:
			return nil, apierror.Dependency()
		}
		result = &ioriv1.EnvironmentDeletionReceipt{CommittedAt: at, Environment: environment, Result: receipt.Result, Revision: revision}
	case store.EnrollWorkloadIdentityRPC:
		if receipt.Result != store.ResultWorkloadEnrolled || address.EnvironmentID != "" {
			return nil, apierror.Dependency()
		}
		description = "Enroll application workload identity"
		result = &ioriv1.WorkloadEnrollmentReceipt{CommittedAt: at, Result: receipt.Result,
			Application: &ioriv1.ApplicationAddress{AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID}}
	case store.ConfirmApplicationRPC, store.ConfirmEnvironmentRPC:
		description = "Confirm resource registration"
		registrationAddress := &ioriv1.RegistrationAddress{
			AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID,
		}
		if receipt.RPC == store.ConfirmEnvironmentRPC {
			registrationAddress.EnvironmentId = proto.String(address.EnvironmentID)
		}
		result = &ioriv1.RegistrationReceipt{CommittedAt: at, Address: registrationAddress, Result: receipt.Result}
	default:
		return nil, apierror.Internal()
	}
	response, err := anypb.New(result)
	if err != nil {
		return nil, apierror.Internal()
	}
	kind, principalID, _ := strings.Cut(receipt.SubjectID, ":")
	return &operation.Operation{
		Id: receipt.ID, Description: description, Done: true,
		CreatedAt: at, ModifiedAt: at, CreatedBy: principalID, PrincipalType: kind, PrincipalId: principalID,
		Result: &operation.Operation_Response{Response: response},
	}, nil
}
