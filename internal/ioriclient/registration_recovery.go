// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"net/http"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/registrationrecovery"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// PrepareReservationRecovery selects the exact parents allocated in the
// original receipt. The intent built from these coordinates must never reserve
// resources again because it lacks the original user-supplied names.
func PrepareReservationRecovery(op *operation.Operation, subject, profile string) (ReservationWrite, *ioriv1.EnvironmentAddress, error) {
	receipt, err := parseReservationReceipt(op)
	if err != nil || !registrationUser(subject) || subject != "user:"+op.GetPrincipalId() ||
		!registrationrecovery.ValidProfile(profile) || receipt.profile != profile {
		return ReservationWrite{}, nil, inputError("Iori reservation receipt does not match this registration profile")
	}
	input := ReservationInput{RecoveryProfile: profile}
	if op.GetResponse().GetTypeUrl() == applicationReservationReceiptType {
		input.ProjectID = receipt.address.GetProjectId()
	} else {
		input.ApplicationID = receipt.address.GetApplicationId()
	}
	write, err := PrepareReservation(input)
	return write, receipt.address, err
}

type RegistrationWorkloadClaim struct {
	Key, Audience string
	Step          string
	KnownAccount  *WorkloadServiceAccountTicket
	Profile       registrationrecovery.Profile
	Credentials   CredentialProvider
}

// RecoverRegistration reads confirmed stages scoped to the original receipt. An
// optional claim binds the original registration credential to its journal.
func (c *Client) RecoverRegistration(ctx context.Context, reservationID, subject, profile string,
	address *ioriv1.EnvironmentAddress, application bool, claim *RegistrationWorkloadClaim,
) (*ioriv1.RegistrationRecovery, ResponseMeta, error) {
	if !ids.IsValid(reservationID, "ior") || !registrationUser(subject) || !registrationrecovery.ValidProfile(profile) || !completeAddress(address) {
		return nil, ResponseMeta{}, inputError("invalid Iori registration recovery coordinates")
	}
	var claimKey string
	var registration *requestCredential
	input := &ioriv1.RecoverRegistrationInput{RecoveryProfile: profile}
	if claim != nil {
		pin := claim.Profile
		if !application || !idempotency.MatchString(claim.Key) || !validWorkloadFederationAudience(claim.Audience) ||
			claim.Credentials == nil || !pin.ValidWorkloadClaim() || pin.Digest() != profile || pin.APIOrigin != c.Origin() {
			return nil, ResponseMeta{}, inputError("invalid Iori workload recovery coordinates")
		}
		if claim.Step != "" {
			input.WorkloadStep = proto.String(claim.Step)
		}
		if claim.KnownAccount != nil {
			input.ServiceAccountId = proto.String(claim.KnownAccount.ServiceAccountID)
			input.ServiceAccountOperationId = proto.String(claim.KnownAccount.OperationID)
		}
		claimKey = claim.Key
		input.ClaimWorkload, input.ClusterId, input.WorkloadAudience = true, proto.String(pin.ClusterID), proto.String(claim.Audience)
		if !registrationrecovery.ValidStep(input) {
			return nil, ResponseMeta{}, inputError("invalid workload claim step")
		}
		input.ClaimProfile = &ioriv1.RegistrationRecoveryClaimProfile{
			ApiOrigin: pin.APIOrigin, PrimaryPortalOrigin: pin.PrimaryPortalOrigin,
			RegistrationPortalOrigin: pin.RegistrationPortalOrigin, WorkloadTrustDigest: pin.WorkloadTrustDigest,
		}
		registration = &requestCredential{
			provider: claim.Credentials, header: wirejson.RegistrationAuthorizationHeader,
			verificationError: "Iori registration credential verification failed",
			clientID:          pin.RegistrationClientID, primaryClientID: pin.PrimaryClientID,
		}
	}
	body, err := protojson.Marshal(input)
	if err != nil {
		return nil, ResponseMeta{}, inputError("cannot encode the Iori registration recovery")
	}
	path := "/iori/v1/reservations/" + reservationID + ":recoverRegistration"
	raw, meta, err := c.doRequest(ctx, http.MethodPost, path, nil, body, claimKey, registration, subject)
	if err != nil {
		return nil, meta, err
	}
	result := new(ioriv1.RegistrationRecovery)
	if wireJSON.Unmarshal(raw, result) != nil || !proto.Equal(result.GetAddress(), address) ||
		(!application && result.Application != nil) || (application && result.Environment != nil && result.Application == nil) ||
		!validRegistrationRecoveryStage(result.GetApplication(), reservationID) ||
		!validRegistrationRecoveryStage(result.GetEnvironment(), reservationID) ||
		(result.Application != nil && result.Application.GetOperationId() == result.GetEnvironment().GetOperationId()) ||
		(claimKey != "" && (result.Application == nil || result.Environment == nil)) ||
		(claimKey == "" && result.WorkloadClaimed != nil) ||
		(input.WorkloadStep != nil && result.WorkloadClaimed == nil) ||
		!registrationrecovery.MatchesKnownAccount(input, result.GetWorkloadObservation()) ||
		!registrationrecovery.ValidObservation(input.GetWorkloadStep(), result.GetWorkloadObservation(), result.GetWorkloadClaimed()) {
		if claimKey != "" {
			return nil, meta, ambiguousMutation()
		}
		return nil, meta, protocolError("invalid Iori registration recovery response")
	}
	return result, meta, nil
}

func validRegistrationRecoveryStage(stage *ioriv1.RegistrationRecoveryStage, reservationID string) bool {
	if stage == nil {
		return true
	}
	version := stage.GetKanameSourceVersion()
	return ids.IsValid(stage.GetOperationId(), "ior") && stage.GetOperationId() != reservationID &&
		version.CheckValid() == nil && registrationversion.Valid(version.AsTime())
}
