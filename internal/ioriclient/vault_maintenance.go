// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"encoding/json"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/vaultinput"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	// MaxOriginalBearerBytes preserves the Kaname introspection form limit.
	MaxOriginalBearerBytes = (16 << 10) - len("token=")
	vaultCloseReceiptType  = "type.googleapis.com/kacho.cloud.iori.v1.VaultIntentCloseReceipt"
)

// ValidMutationCredentials validates the original bearer and idempotency header
// without altering their bytes.
func ValidMutationCredentials(bearer, key string) bool {
	return len(bearer) <= MaxOriginalBearerBytes && bearerToken.MatchString(bearer) && idempotency.MatchString(key)
}

// VaultIntentCloseInput holds the closed maintenance request and its retry key.
type VaultIntentCloseInput struct {
	EnvironmentID  string `json:"environmentId"`
	IntentID       string `json:"intentId"`
	Reason         string `json:"reason"`
	TicketID       string `json:"ticketId"`
	IdempotencyKey string `json:"-"`
}

func (input VaultIntentCloseInput) Encode() ([]byte, error) {
	switch {
	case !environmentID.MatchString(input.EnvironmentID):
		return nil, inputError("invalid Vault intent Environment ID")
	case !ids.IsValid(input.IntentID, "ior"):
		return nil, inputError("invalid Vault intent ID")
	case !kanameID.MatchString(input.TicketID):
		return nil, inputError("invalid investigation ticket ID")
	case !idempotency.MatchString(input.IdempotencyKey):
		return nil, inputError("invalid Vault intent close idempotency key")
	}
	switch input.Reason {
	case "initiator_unavailable", "outcome_unverifiable", "incident_stop":
	default:
		return nil, inputError("invalid Vault intent close reason")
	}
	return json.Marshal(input)
}

// DecodeVaultIntentClose checks the terminal receipt and its exact input.
func DecodeVaultIntentClose(raw []byte, input VaultIntentCloseInput) (*operation.Operation, error) {
	op := new(operation.Operation)
	var shape struct {
		CreatedAt            string          `json:"createdAt"`
		ModifiedAt           string          `json:"modifiedAt"`
		Metadata             json.RawMessage `json:"metadata"`
		Error                json.RawMessage `json:"error"`
		PrincipalDisplayName json.RawMessage `json:"principalDisplayName"`
		Response             struct {
			Version json.RawMessage `json:"version"`
		} `json:"response"`
	}
	if wireJSON.Unmarshal(raw, op) != nil || !validOperationEnvelope(op) || json.Unmarshal(raw, &shape) != nil ||
		!operationTimeUTC.MatchString(shape.CreatedAt) || shape.CreatedAt != shape.ModifiedAt ||
		shape.Metadata != nil || shape.Error != nil || (shape.PrincipalDisplayName != nil && string(shape.PrincipalDisplayName) != `""`) ||
		op.GetResponse().GetTypeUrl() != vaultCloseReceiptType || op.GetId() == input.IntentID ||
		!kanameID.MatchString(op.GetPrincipalId()) || op.GetCreatedBy() != op.GetPrincipalId() {
		return nil, ambiguousMutation()
	}
	switch op.GetPrincipalType() {
	case "user", "service_account":
	default:
		return nil, ambiguousMutation()
	}
	receipt := new(ioriv1.VaultIntentCloseReceipt)
	if op.GetResponse().UnmarshalTo(receipt) != nil || !completeAddress(receipt.GetAddress()) ||
		receipt.GetAddress().GetEnvironmentId() != input.EnvironmentID || receipt.GetIntentId() != input.IntentID ||
		receipt.GetReason() != input.Reason || receipt.GetTicketId() != input.TicketID || receipt.GetResult() != "closed" ||
		!correlationID.MatchString(receipt.GetAuditId()) || !vaultinput.ValidItemID(receipt.GetKind(), receipt.GetItemId()) ||
		receipt.GetVersion() < 1 || !canonicalNumber(shape.Response.Version, receipt.GetVersion()) {
		return nil, ambiguousMutation()
	}
	switch receipt.GetAction() {
	case "create", "update", "delete":
	default:
		return nil, ambiguousMutation()
	}
	op.Description = "Close Vault intent"
	return op, nil
}

// DecodeVaultIntentCloseError validates the private ingress's Iori status.
func DecodeVaultIntentCloseError(raw []byte, status int) error {
	return parseAPIError(raw, status, Challenge{}, true)
}
