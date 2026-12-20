// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"strings"

	"github.com/PRO-Robotech/corelib/acrlevel"
	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func (s *Service) Delete(ctx context.Context, request *ioriv1.DeleteEnvironmentRequest) (*operation.Operation, error) {
	if s.reservations == nil {
		return nil, apierror.NotFound()
	}
	caller, err := publicMutationAttempt(ctx)
	if err != nil {
		return nil, err
	}
	if err := authorizeEnvironmentDeletionActor(caller); err != nil {
		return nil, err
	}
	id := request.GetEnvironmentId()
	if !environmentIDPattern.MatchString(id) {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/environmentId", "FORMAT", "invalid environment ID")
	}
	if request.ExpectedRevision == nil || request.GetExpectedRevision() < 0 {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/expectedRevision", "FORMAT", "provide expected revision 0")
	}
	address, err := s.authorizedEnvironmentReservation(ctx, caller, request.GetApplicationId(), "v_readapplication")
	if err != nil {
		return nil, err
	}
	address.EnvironmentID = id
	if err := s.chargeRequest(ctx, caller, address, true); err != nil {
		return nil, err
	}
	if request.GetExpectedRevision() != 0 {
		return nil, apierror.Detail(codes.Aborted, "SPEC_CONFLICT", "environment deletion requires expected revision 0", "reread_target", false)
	}
	// The quota transaction may complete after the parent permission changes.
	if err := s.checkAccess(ctx, caller, "iori_application:"+address.ApplicationID, "v_reserveenvironment", ""); err != nil {
		return nil, err
	}
	mutation := newReservation(caller, address, &id)
	receipt, err := s.reservations.repo.DeleteEnvironmentReservation(ctx, mutation)
	if errors.Is(err, store.ErrEnvironmentDeletionIneligible) {
		return nil, apierror.Detail(codes.Aborted, "ENVIRONMENT_NOT_DRAFT",
			"only an unused, unconfirmed environment reserved separately from its application can be deleted", "reread_target", false)
	}
	if err != nil {
		return nil, reservationError(err)
	}
	return operationMessage(receipt)
}

func authorizeEnvironmentDeletionActor(caller attempt) error {
	if !strings.HasPrefix(caller.actor.SubjectID, "user:") {
		return apierror.NotFound()
	}
	if caller.actor.Level < acrlevel.Rank("2") {
		return apierror.InsufficientAuthentication()
	}
	return nil
}
