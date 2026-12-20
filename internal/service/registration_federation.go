// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/registrationrecovery"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type WorkloadObservationQuery struct {
	ServiceAccountID, ServiceAccountOperationID string
	Issuance                                    bool
}

// The service account claim only permits the first external write. A second
// journal can continue after a lost reply when Kaname proves the reservation
// produced a specific live account. Neither a name nor an absent listing is
// sufficient. Issuance readback cannot acquire or renew either grant.
func (s *Service) recoverRegistrationFederation(ctx context.Context, caller attempt, reservation *store.Receipt,
	result *ioriv1.RegistrationRecovery, bearer string, input *ioriv1.RecoverRegistrationInput, actor access.Actor,
) (*ioriv1.RegistrationRecovery, error) {
	repo, ok := s.repo.(registrationFederationRepository)
	observe := s.workloadEnrollment.config.Observe
	if !ok || observe == nil {
		return nil, apierror.NotFound()
	}
	step := input.GetWorkloadStep()
	observed, err := observe(ctx, *reservation, actor, bearer, WorkloadObservationQuery{
		ServiceAccountID: input.GetServiceAccountId(), ServiceAccountOperationID: input.GetServiceAccountOperationId(),
		Issuance: step == registrationrecovery.Issuance,
	})
	if errors.Is(err, access.ErrUnauthenticated) {
		return nil, apierror.Authentication()
	}
	if errors.Is(err, ErrWorkloadIssuanceRejected) {
		return nil, provisioningIncomplete()
	}
	if err != nil {
		return nil, apierror.DependencyFor(apierror.SourceKaname, err)
	}
	if !registrationrecovery.ValidObservation(step, observed, false) || !registrationrecovery.MatchesKnownAccount(input, observed) {
		return nil, provisioningIncomplete()
	}
	// Replay both authorization checks after external I/O, before touching WAL
	// or returning any evidence to a caller whose access could have changed.
	if err := s.authorizeRecoveredWorkloadClaim(ctx, caller, reservation, result, bearer, input); err != nil {
		return nil, err
	}
	var claimed bool
	if step == registrationrecovery.Federation {
		claimed, err = repo.ClaimRegistrationFederation(ctx, *reservation, caller.idempotencyKey, observed.ServiceAccountId, observed.ServiceAccountOperationId)
		if err != nil {
			return nil, storageError(err)
		}
	}
	result.WorkloadObservation = observed
	result.WorkloadClaimed = proto.Bool(claimed)
	return result, nil
}
