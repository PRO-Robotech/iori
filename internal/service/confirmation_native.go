// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/store"
)

func (s *Service) confirmNativeRegistration(ctx context.Context, caller attempt, rpc, id string, version time.Time) (*operation.Operation, error) {
	cfg := s.confirmation
	userID, human := strings.CutPrefix(caller.actor.SubjectID, "user:")
	if cfg == nil || !human || !kanameIDPattern.MatchString(userID) {
		return nil, apierror.NotFound()
	}
	if rpc == store.ConfirmApplicationRPC && !applicationIDPattern.MatchString(id) {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/applicationId", "FORMAT", "invalid application ID")
	}
	if rpc == store.ConfirmEnvironmentRPC && !environmentIDPattern.MatchString(id) {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/environmentId", "FORMAT", "invalid environment ID")
	}
	row, err := cfg.repo.GetRegistration(ctx, rpc, id)
	if err != nil {
		return nil, storageError(err)
	}
	address := row.Address
	creator := store.Creator{SubjectID: caller.actor.SubjectID, SubjectKind: "user", ClientID: caller.actor.ClientID}
	if !validApplicationAddress(applicationAddress(address), address.ApplicationID) ||
		(rpc == store.ConfirmApplicationRPC && (address.ApplicationID != id || address.EnvironmentID != "")) ||
		(rpc == store.ConfirmEnvironmentRPC && address.EnvironmentID != id) {
		return nil, apierror.NotFound()
	}
	if err := s.authorizeNativeConfirmation(ctx, caller, rpc, row); err != nil {
		return nil, err
	}
	if !row.ParentConfirmed {
		return nil, provisioningIncomplete()
	}
	if err := s.chargeRequest(ctx, caller, address, true); err != nil {
		return nil, err
	}
	query := cfg.nativeRegistrationQuery(caller, rpc, row, version)

	// The same idempotency lane serves signed and native confirmations. Domain
	// separation binds a native attempt to the supplied exact Kaname version.
	hash := sha256.Sum256([]byte("native-registration\x00" + query.SourceVersion))
	mutation := store.ConfirmationRequest{
		Address: address, RPC: rpc, SubjectID: creator.SubjectID, SubjectKind: creator.SubjectKind, ClientID: creator.ClientID,
		OwnerAccountID: caller.ownerAccount(address.AccountID), Key: caller.idempotencyKey,
		OperationID: ids.NewID("ior"), RequestID: caller.requestID, RequestHash: hash[:],
		RuleVersion: confirmationRuleVersion, NativeSourceVersion: version,
	}
	readErr := cfg.checkRegistry(ctx, query)
	receipt, err := cfg.repo.ConfirmRegistration(ctx, mutation,
		func(locked store.Registration, existing *store.Receipt) (store.ProofBinding, error) {
			if !sameReservation(row, locked) {
				return store.ProofBinding{}, provisioningIncomplete()
			}
			if err := s.authorizeNativeConfirmation(ctx, caller, rpc, locked); err != nil {
				return store.ProofBinding{}, err
			}
			if err := registrationReadError(readErr, existing != nil); err != nil {
				return store.ProofBinding{}, err
			}
			return store.ProofBinding{NativeSourceVersion: version}, nil
		})
	if err != nil {
		if errors.Is(err, store.ErrIdempotencyConflict) || errors.Is(err, store.ErrProofConflict) {
			if current := s.authorizeNativeConfirmation(ctx, caller, rpc, row); current != nil {
				return nil, current
			}
			if readErr != nil {
				return nil, registrationReadError(readErr, true)
			}
		}
		if errors.Is(err, store.ErrProofConflict) {
			return nil, apierror.Field(codes.InvalidArgument, "EVIDENCE_INVALID", "/kanameSourceVersion", "FORMAT", "native registration version conflicts with confirmation")
		}
		return nil, confirmationError(err)
	}
	return operationMessage(receipt)
}

func (s *Service) authorizeNativeConfirmation(ctx context.Context, caller attempt, rpc string, row store.Registration) error {
	creator := store.Creator{SubjectID: caller.actor.SubjectID, SubjectKind: "user", ClientID: caller.actor.ClientID}
	if row.Creator == nil || *row.Creator != creator || !strings.HasPrefix(creator.SubjectID, "user:") {
		return apierror.NotFound()
	}
	if err := s.checkAccess(ctx, caller, "project:"+row.Address.ProjectID, "admin", ""); err != nil {
		return err
	}
	return s.checkConfirmationAccess(ctx, caller, rpc, row.Address.ApplicationID)
}

func (c *confirmation) nativeRegistrationQuery(caller attempt, rpc string, row store.Registration, version time.Time) RegistrationQuery {
	query, _ := registrationQuery(rpc, row, c.config.ModelRevision, c.config.ModelDigest, caller.requestID)
	query.SourceVersion = registrationversion.Format(version)
	query.ExpectedNativeCreator = caller.actor.SubjectID
	return query
}
