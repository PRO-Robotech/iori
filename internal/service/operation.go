// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"strings"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type Operations struct {
	operation.UnimplementedOperationServiceServer
	deployment *Service
}

func (s *Service) Operations() *Operations { return &Operations{deployment: s} }

func (o *Operations) Get(ctx context.Context, request *operation.GetOperationRequest) (*operation.Operation, error) {
	receipt, err := o.receipt(ctx, request.GetOperationId())
	if err != nil {
		return nil, err
	}
	return operationMessage(receipt)
}

func (o *Operations) Cancel(ctx context.Context, request *operation.CancelOperationRequest) (*operation.Operation, error) {
	if _, err := o.receipt(ctx, request.GetOperationId()); err != nil {
		return nil, err
	}
	return nil, apierror.Detail(codes.FailedPrecondition, "OPERATION_TERMINAL",
		"operation is already complete", "reread_target", false)
}

func (o *Operations) receipt(ctx context.Context, id string) (*store.Receipt, error) {
	caller, err := publicAttempt(ctx)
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
	if scope == nil || scope.SubjectID != caller.actor.SubjectID ||
		scope.Audience != caller.surface || scope.RPC != store.ReplaceSpecRPC {
		return nil, apierror.NotFound()
	}
	env, err := o.deployment.authorizedEnvironment(ctx, caller, scope.Address.EnvironmentID, writeSpec, false)
	if err != nil {
		return nil, err
	}
	if env.Address != scope.Address {
		return nil, apierror.NotFound()
	}
	receipt, err := repo.GetReceipt(ctx, id)
	if err != nil {
		return nil, storageError(err)
	}
	if receipt == nil || receipt.SubjectID != scope.SubjectID || receipt.Address != scope.Address {
		return nil, apierror.NotFound()
	}
	return receipt, nil
}

func operationMessage(receipt *store.Receipt) (*operation.Operation, error) {
	if receipt == nil {
		return nil, apierror.Internal()
	}
	at := timestamppb.New(receipt.CommittedAt)
	address := receipt.Address
	response, err := anypb.New(&ioriv1.ReplaceSpecReceipt{
		Address: &ioriv1.EnvironmentAddress{
			AccountId: address.AccountID, ProjectId: address.ProjectID,
			ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID,
		},
		CommittedAt: at, Revision: receipt.Revision, Result: receipt.Result,
	})
	if err != nil {
		return nil, apierror.Internal()
	}
	kind, principalID, _ := strings.Cut(receipt.SubjectID, ":")
	return &operation.Operation{
		Id: receipt.ID, Description: "Replace environment specification", Done: true,
		CreatedAt: at, ModifiedAt: at, CreatedBy: principalID, PrincipalType: kind, PrincipalId: principalID,
		Result: &operation.Operation_Response{Response: response},
	}, nil
}
