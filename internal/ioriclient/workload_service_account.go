// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"fmt"
	"net/http"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

// WorkloadReservationLabel ties the public Kaname operation and live object
// to the initial Iori reservation. It is never an authorization credential.
const WorkloadReservationLabel = "iori-reservation"

const createWorkloadServiceAccountPath = "/iam/v1/serviceAccounts"

// WorkloadServiceAccountTicket carries only the public operation coordinates.
type WorkloadServiceAccountTicket struct {
	OperationID      string `json:"operationId"`
	ServiceAccountID string `json:"serviceAccountId"`
}

func (c *ChildRegistrationClient) SubmitWorkloadServiceAccount(ctx context.Context, accountID, appID,
	expectedSubjectID, reservationID string, beforeSubmit func() error,
) (WorkloadServiceAccountTicket, ResponseMeta, error) {
	if !ids.IsValid(accountID, "acc") || !applicationID.MatchString(appID) || !ids.IsValid(reservationID, "ior") {
		return WorkloadServiceAccountTicket{}, ResponseMeta{}, inputError("invalid account or application for Kaname workload registration")
	}
	ctx, cancel := context.WithTimeout(ctx, defaultRequestTimeout)
	defer cancel()
	credential, err := c.nativeKanameCredential(ctx, expectedSubjectID)
	if err != nil {
		return WorkloadServiceAccountTicket{}, ResponseMeta{}, err
	}
	request := &iamv1.CreateServiceAccountRequest{AccountId: accountID, Name: "iori-" + appID,
		Labels: map[string]string{WorkloadReservationLabel: reservationID}}
	body, err := protojson.Marshal(request)
	if err != nil {
		return WorkloadServiceAccountTicket{}, ResponseMeta{}, inputError("cannot encode the Kaname workload service account")
	}
	if beforeSubmit != nil {
		if err := beforeSubmit(); err != nil {
			return WorkloadServiceAccountTicket{}, ResponseMeta{}, err
		}
	}
	raw, meta, err := c.nativeKanameJSON(ctx, http.MethodPost, createWorkloadServiceAccountPath, body, credential, maxChildRegistrationReply)
	if err != nil {
		return WorkloadServiceAccountTicket{}, meta, err
	}
	defer clear(raw)
	ticket, _, err := decodeWorkloadServiceAccount(raw, accountID, appID, expectedSubjectID, WorkloadServiceAccountTicket{})
	if err != nil && ticket.OperationID == "" {
		return ticket, meta, ambiguousMutation()
	}
	return ticket, meta, err
}

// PollWorkloadServiceAccount reads the original operation by ID. It never
// submits another account creation after an ambiguous response.
func (c *ChildRegistrationClient) PollWorkloadServiceAccount(ctx context.Context, accountID, appID,
	expectedSubjectID string, ticket WorkloadServiceAccountTicket,
) (bool, ResponseMeta, error) {
	if !ids.IsValid(accountID, "acc") || !applicationID.MatchString(appID) ||
		!ids.IsValid(ticket.OperationID, "iop") || !ids.IsValid(ticket.ServiceAccountID, "sva") {
		return false, ResponseMeta{}, inputError("invalid Kaname workload service account operation")
	}
	ctx, cancel := context.WithTimeout(ctx, defaultRequestTimeout)
	defer cancel()
	credential, err := c.nativeKanameCredential(ctx, expectedSubjectID)
	if err != nil {
		return false, ResponseMeta{}, err
	}
	return c.pollWorkloadServiceAccount(ctx, accountID, appID, expectedSubjectID, ticket, credential)
}

func (c *ChildRegistrationClient) pollWorkloadServiceAccount(ctx context.Context, accountID, appID, expectedSubjectID string,
	ticket WorkloadServiceAccountTicket, credential Credential,
) (bool, ResponseMeta, error) {
	raw, meta, err := c.nativeKanameJSON(ctx, http.MethodGet, nativeKanameOperationsPath+ticket.OperationID, nil, credential, maxChildRegistrationReply)
	if err != nil {
		return false, meta, err
	}
	defer clear(raw)
	_, complete, err := decodeWorkloadServiceAccount(raw, accountID, appID, expectedSubjectID, ticket)
	return complete, meta, err
}

func decodeWorkloadServiceAccount(raw []byte, accountID, appID, subjectID string,
	expected WorkloadServiceAccountTicket,
) (WorkloadServiceAccountTicket, bool, error) {
	invalid := protocolError("Kaname service account operation does not match the workload registration")
	op := new(operation.Operation)
	if wireJSON.Unmarshal(raw, op) != nil || !ids.IsValid(op.GetId(), "iop") ||
		op.GetPrincipalType() != "user" || subjectID != "user:"+op.GetPrincipalId() || op.GetCreatedBy() != op.GetPrincipalId() ||
		op.GetMetadata().GetTypeUrl() != "type.googleapis.com/kaname.cloud.iam.v1.CreateServiceAccountMetadata" {
		return WorkloadServiceAccountTicket{}, false, invalid
	}
	metadata := new(iamv1.CreateServiceAccountMetadata)
	if op.GetMetadata().UnmarshalTo(metadata) != nil || metadata.GetAccountId() != accountID ||
		!ids.IsValid(metadata.GetServiceAccountId(), "sva") {
		return WorkloadServiceAccountTicket{}, false, invalid
	}
	ticket := WorkloadServiceAccountTicket{OperationID: op.GetId(), ServiceAccountID: metadata.GetServiceAccountId()}
	if expected != (WorkloadServiceAccountTicket{}) && expected != ticket {
		return WorkloadServiceAccountTicket{}, false, invalid
	}
	if !op.GetDone() {
		if op.GetResponse() != nil || op.GetError() != nil {
			return WorkloadServiceAccountTicket{}, false, invalid
		}
		return ticket, false, nil
	}
	if failure := op.GetError(); failure != nil {
		return ticket, false, protocolError(fmt.Sprintf("Kaname rejected the workload service account operation (gRPC code %d)", failure.GetCode()))
	}
	account := new(iamv1.ServiceAccount)
	if op.GetResponse().GetTypeUrl() != "type.googleapis.com/kaname.cloud.iam.v1.ServiceAccount" ||
		op.GetResponse().UnmarshalTo(account) != nil || account.GetAccountId() != accountID ||
		account.GetId() != ticket.ServiceAccountID || account.GetName() != "iori-"+appID || !account.GetEnabled() {
		return ticket, false, invalid
	}
	return ticket, true, nil
}
