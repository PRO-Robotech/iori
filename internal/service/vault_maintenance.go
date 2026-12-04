// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
)

const vaultMaintenanceAttemptBudget = 3 * time.Second

type VaultMaintenanceRepository interface {
	GetEnvironment(context.Context, string) (store.Environment, error)
	CloseVaultIntent(context.Context, store.VaultCloseRequest) (*store.VaultCloseReceipt, error)
}

// VaultMaintenanceAdmission checks the dedicated maintenance credential in
// the ingress context for this verified operator and exact Environment and
// intent. It returns the credential's expiry, or access.ErrUnauthenticated
// for missing or rejected credentials. It runs on every attempt.
type VaultMaintenanceAdmission interface {
	AdmitVaultIntentClose(ctx context.Context, operator access.Actor, environmentID, intentID string) (time.Time, error)
}

// VaultIntentCloseInput is the complete client-supplied maintenance request.
type VaultIntentCloseInput struct {
	EnvironmentID, IntentID, Reason, TicketID, IdempotencyKey string
}

// VaultMaintenance handles intent closure for the dedicated ingress.
type VaultMaintenance struct {
	repo         VaultMaintenanceRepository
	authority    access.Authority
	registration Registration
	admission    VaultMaintenanceAdmission
	keys         *vaultinput.KeyRing
}

func NewVaultMaintenance(repo VaultMaintenanceRepository, authority access.Authority, registration Registration,
	admission VaultMaintenanceAdmission, keys *vaultinput.KeyRing) (*VaultMaintenance, error) {
	if repo == nil || authority == nil || registration == nil || admission == nil || keys == nil {
		return nil, errors.New("vault maintenance requires durable storage, operator authority, registration, maintenance admission and Vault fingerprint keys")
	}
	return &VaultMaintenance{repo: repo, authority: authority, registration: registration, admission: admission, keys: keys}, nil
}

// CloseIntent takes the original bearer and server-assigned request ID from the
// dedicated ingress. The terminal Operation response is a Struct with address,
// intentId, kind, itemId, action, version (decimal string), result, auditId,
// reason and ticketId.
func (s *VaultMaintenance) CloseIntent(ctx context.Context, bearer, requestID string, input VaultIntentCloseInput) (*operation.Operation, error) {
	ctx, endAttempt := context.WithTimeout(ctx, vaultMaintenanceAttemptBudget)
	defer endAttempt()
	if err := input.validate(); err != nil {
		return nil, err
	}
	if bearer == "" {
		return nil, apierror.Authentication()
	}
	if !kanameIDPattern.MatchString(requestID) {
		return nil, apierror.Internal()
	}
	ctx = access.WithTraceID(ctx, requestID)
	operator, err := s.authority.Authenticate(ctx, bearer)
	if err != nil {
		return nil, authorityError(err)
	}
	kind, principalID, _ := strings.Cut(operator.SubjectID, ":")
	if (kind != "user" && kind != "service_account") || !kanameIDPattern.MatchString(principalID) ||
		!kanameIDPattern.MatchString(operator.ClientID) || !operator.ExpiresAt.After(time.Now()) {
		return nil, apierror.Authentication()
	}
	ctx, endOperatorAttempt := context.WithDeadline(ctx, operator.ExpiresAt)
	defer endOperatorAttempt()
	maintenanceExpiry, err := s.admission.AdmitVaultIntentClose(ctx, operator, input.EnvironmentID, input.IntentID)
	if err != nil {
		return nil, authorityError(err)
	}
	if !maintenanceExpiry.After(time.Now()) {
		return nil, apierror.Authentication()
	}
	ctx, endMaintenanceAttempt := context.WithDeadline(ctx, maintenanceExpiry)
	defer endMaintenanceAttempt()

	allowed, err := s.authority.Check(ctx, operator, "iori_environment:"+input.EnvironmentID, "v_closevaultintent")
	if err != nil {
		return nil, authorityError(err)
	}
	if !allowed {
		return nil, apierror.NotFound()
	}
	environment, err := s.repo.GetEnvironment(ctx, input.EnvironmentID)
	if err != nil {
		return nil, storageError(err)
	}
	address := environment.Address
	if !environment.Confirmed || address.EnvironmentID != input.EnvironmentID ||
		!vaultAddressMatches(attempt{actor: operator}, address) {
		return nil, apierror.NotFound()
	}
	registered, err := s.registration.Confirmed(ctx, address)
	if err != nil {
		return nil, authorityError(err)
	}
	if !registered {
		return nil, apierror.NotFound()
	}
	if ctx.Err() != nil {
		return nil, apierror.Dependency()
	}

	body := vaultinput.CloseInput{AccountID: address.AccountID, ProjectID: address.ProjectID,
		ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
		IntentID: input.IntentID, Reason: input.Reason, TicketID: input.TicketID}
	digest, err := s.keys.CloseDigest(body)
	if err != nil {
		return nil, apierror.Dependency()
	}
	request := store.VaultCloseRequest{
		Address: address, IntentID: input.IntentID, OperationID: ids.NewID("ior"), RequestID: requestID,
		Actor:          store.Creator{SubjectID: operator.SubjectID, SubjectKind: kind, ClientID: operator.ClientID},
		OwnerAccountID: address.AccountID, Key: input.IdempotencyKey, Reason: input.Reason, TicketID: input.TicketID,
		Fingerprint: store.VaultFingerprint{KeyID: digest.KeyID, RuleVersion: digest.RuleVersion, MAC: digest.MAC},
		MatchFingerprint: func(ruleVersion int64, keyID string) ([32]byte, error) {
			return s.keys.CloseMAC(body, ruleVersion, keyID)
		},
	}
	receipt, err := s.repo.CloseVaultIntent(ctx, request)
	if err != nil {
		return nil, vaultStorageError(err)
	}
	if ctx.Err() != nil {
		return nil, apierror.Dependency()
	}
	return vaultCloseOperation(receipt, request, principalID)
}

func (input VaultIntentCloseInput) validate() error {
	if !environmentIDPattern.MatchString(input.EnvironmentID) {
		return apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/environmentId", "FORMAT", "invalid environment ID")
	}
	if !ids.IsValid(input.IntentID, "ior") {
		return apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/intentId", "FORMAT", "invalid Vault intent ID")
	}
	switch input.Reason {
	case "initiator_unavailable", "outcome_unverifiable", "incident_stop":
	default:
		return apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/reason", "FORMAT", "invalid Vault intent close reason")
	}
	if !kanameIDPattern.MatchString(input.TicketID) {
		return apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/ticketId", "FORMAT", "provide a valid investigation ticket ID")
	}
	if !idempotencyPattern.MatchString(input.IdempotencyKey) {
		return apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/idempotencyKey", "FORMAT", "provide a valid idempotency key")
	}
	return nil
}

func vaultCloseOperation(receipt *store.VaultCloseReceipt, request store.VaultCloseRequest, principalID string) (*operation.Operation, error) {
	if receipt == nil || !ids.IsValid(receipt.ID, "ior") || receipt.ID == request.IntentID ||
		uuid.Validate(receipt.AuditID) != nil || receipt.ClosedAt.IsZero() ||
		receipt.Reason != request.Reason || receipt.TicketID != request.TicketID {
		return nil, apierror.Dependency()
	}
	intent := receipt.Intent
	if intent.State != store.VaultIntentClosed || intent.Address != request.Address || intent.ID != request.IntentID ||
		intent.AuditID != receipt.AuditID || !intent.CommittedAt.Equal(receipt.ClosedAt) || intent.Version <= 0 ||
		!vaultinput.ValidItemID(intent.Kind, intent.ItemID) {
		return nil, apierror.Dependency()
	}
	switch intent.Action {
	case "create", "update", "delete":
	default:
		return nil, apierror.Dependency()
	}
	fields, err := structpb.NewStruct(map[string]any{
		"address": map[string]any{"accountId": intent.Address.AccountID, "projectId": intent.Address.ProjectID,
			"applicationId": intent.Address.ApplicationID, "environmentId": intent.Address.EnvironmentID},
		"intentId": intent.ID, "kind": intent.Kind, "itemId": intent.ItemID, "action": intent.Action,
		"version": strconv.FormatInt(intent.Version, 10), "result": "closed", "auditId": receipt.AuditID,
		"reason": receipt.Reason, "ticketId": receipt.TicketID,
	})
	if err != nil {
		return nil, apierror.Internal()
	}
	var response anypb.Any
	if err := anypb.MarshalFrom(&response, fields, proto.MarshalOptions{Deterministic: true}); err != nil {
		return nil, apierror.Internal()
	}
	at := timestamppb.New(receipt.ClosedAt)
	return &operation.Operation{
		Id: receipt.ID, Description: "Close Vault intent", Done: true, CreatedAt: at, ModifiedAt: at,
		CreatedBy: principalID, PrincipalId: principalID, PrincipalType: request.Actor.SubjectKind,
		Result: &operation.Operation_Response{Response: &response},
	}, nil
}
