// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"net/http"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const vaultRegistrationReceiptType = "type.googleapis.com/kacho.cloud.iori.v1.VaultItemRegistrationReceipt"

type NativeVaultRegistrationWrite struct {
	Child             NativeRegistrationWrite
	address           *ioriv1.EnvironmentAddress
	createOperationID string
	kind, itemID      string
}

// PrepareNativeVaultRegistration derives both calls from the original Create receipt.
func PrepareNativeVaultRegistration(op *operation.Operation, kind, subjectID string) (NativeVaultRegistrationWrite, error) {
	receipt, err := DecodeVaultReceipt(op, subjectID)
	item := receipt.GetItem()
	if err != nil || !registrationUser(subjectID) || receipt.GetResult() != "created" ||
		item.GetKind() != kind || !completeAddress(item.GetAddress()) {
		return NativeVaultRegistrationWrite{}, inputError("confirmation requires the caller's Create receipt for the same resource kind")
	}
	address, itemID := item.GetAddress(), item.GetId()
	return NativeVaultRegistrationWrite{
		Child: NativeRegistrationWrite{
			confirmPath: "/iori/v1/" + kind + "s/" + itemID + ":confirmRegistration",
			child: &iamv1.RegisterChildRequest{ResourceType: "iori." + kind, ResourceId: itemID,
				ParentId: address.GetEnvironmentId(), ProjectId: address.GetProjectId()},
		},
		address: address, createOperationID: op.GetId(), kind: kind, itemID: itemID,
	}, nil
}

// ConfirmVaultRegistration uses the Create operation ID as a stable idempotency key.
func (c *Client) ConfirmVaultRegistration(ctx context.Context, write NativeVaultRegistrationWrite,
	version time.Time, subjectID string,
) (*operation.Operation, ResponseMeta, error) {
	if write.Child.confirmPath == "" || !registrationversion.Valid(version) ||
		!idempotency.MatchString(write.createOperationID) || !registrationUser(subjectID) {
		return nil, ResponseMeta{}, inputError("invalid Iori Vault registration confirmation")
	}
	body, err := protojson.Marshal(&ioriv1.ConfirmVaultRegistrationInput{
		CreateOperationId: write.createOperationID, KanameSourceVersion: timestamppb.New(version),
	})
	if err != nil {
		return nil, ResponseMeta{}, inputError("cannot encode Iori Vault registration confirmation")
	}
	raw, meta, err := c.doRequest(ctx, http.MethodPost, write.Child.confirmPath, nil, body, write.createOperationID, nil, subjectID)
	if err != nil {
		return nil, meta, err
	}
	op, err := readOperation(raw)
	if err != nil {
		return nil, meta, ambiguousMutation()
	}
	receipt, err := parseVaultRegistrationReceipt(op)
	if err != nil || subjectID != "user:"+op.GetPrincipalId() || receipt.GetKind() != write.kind ||
		receipt.GetItemId() != write.itemID || receipt.GetCreateOperationId() != write.createOperationID ||
		!receipt.GetKanameSourceVersion().AsTime().Equal(version) || !sameVaultRegistrationAddress(receipt.GetAddress(), write.address) {
		return nil, meta, ambiguousMutation()
	}
	return op, meta, nil
}

func sameVaultRegistrationAddress(a, b *ioriv1.EnvironmentAddress) bool {
	return a.GetAccountId() == b.GetAccountId() && a.GetProjectId() == b.GetProjectId() &&
		a.GetApplicationId() == b.GetApplicationId() && a.GetEnvironmentId() == b.GetEnvironmentId()
}

func parseVaultRegistrationReceipt(op *operation.Operation) (*ioriv1.VaultItemRegistrationReceipt, error) {
	invalid := protocolError("invalid Iori Vault registration receipt")
	receipt := new(ioriv1.VaultItemRegistrationReceipt)
	if !validOperationEnvelope(op) || op.GetPrincipalType() != "user" ||
		!kanameID.MatchString(op.GetPrincipalId()) || op.GetCreatedBy() != op.GetPrincipalId() ||
		op.GetResponse().GetTypeUrl() != vaultRegistrationReceiptType || op.GetResponse().UnmarshalTo(receipt) != nil ||
		!completeAddress(receipt.GetAddress()) || !vaultinput.ValidItemID(receipt.GetKind(), receipt.GetItemId()) ||
		!ids.IsValid(receipt.GetCreateOperationId(), "ior") || receipt.GetCreateOperationId() == op.GetId() ||
		receipt.GetKanameSourceVersion().CheckValid() != nil || !registrationversion.Valid(receipt.GetKanameSourceVersion().AsTime()) ||
		receipt.GetCommittedAt().CheckValid() != nil {
		return nil, invalid
	}
	at := receipt.GetCommittedAt().AsTime()
	if !at.Equal(op.GetCreatedAt().AsTime()) || !at.Equal(op.GetModifiedAt().AsTime()) {
		return nil, invalid
	}
	return receipt, nil
}
