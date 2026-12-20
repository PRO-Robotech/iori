// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/protobuf/proto"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const environmentDeletionReceiptType = "type.googleapis.com/kacho.cloud.iori.v1.EnvironmentDeletionReceipt"

// DeleteEnvironment discards an unused reservation with expected revision zero.
// The server binds successful retries to the same immutable environment ID.
func (c *Client) DeleteEnvironment(ctx context.Context, appID, envID, subjectID, key string) (*operation.Operation, ResponseMeta, error) {
	userID, human := strings.CutPrefix(subjectID, "user:")
	if !applicationID.MatchString(appID) || !environmentID.MatchString(envID) ||
		!human || userID == "" || !idempotency.MatchString(key) {
		return nil, ResponseMeta{}, inputError("invalid Iori environment deletion target or credential")
	}
	query := url.Values{"applicationId": {appID}, "expectedRevision": {"0"}}
	raw, meta, err := c.doRequest(ctx, http.MethodDelete, environmentsPath+envID, query, nil, key, nil, subjectID)
	if err != nil {
		return nil, meta, err
	}
	op, err := readOperation(raw)
	if err != nil {
		return nil, meta, ambiguousMutation()
	}
	receipt, err := parseEnvironmentDeletionReceipt(op)
	address := receipt.GetEnvironment()
	if err != nil || receipt.GetResult() != "discarded" || address.GetApplicationId() != appID || address.GetEnvironmentId() != envID || op.GetPrincipalId() != userID {
		return nil, meta, ambiguousMutation()
	}
	return op, meta, nil
}

func parseEnvironmentDeletionReceipt(op *operation.Operation) (*ioriv1.EnvironmentDeletionReceipt, error) {
	receipt := new(ioriv1.EnvironmentDeletionReceipt)
	if op.GetResponse().GetTypeUrl() != environmentDeletionReceiptType || op.GetResponse().UnmarshalTo(receipt) != nil ||
		!completeAddress(receipt.GetEnvironment()) ||
		!(receipt.GetResult() == "discarded" && receipt.Revision == nil || receipt.GetResult() == "retired" && receipt.GetRevision() > 0) ||
		receipt.GetCommittedAt().CheckValid() != nil || !proto.Equal(receipt.GetCommittedAt(), op.GetCreatedAt()) ||
		!proto.Equal(receipt.GetCommittedAt(), op.GetModifiedAt()) || op.GetPrincipalType() != "user" ||
		op.GetPrincipalId() == "" || op.GetCreatedBy() != op.GetPrincipalId() {
		return nil, protocolError("invalid Iori environment deletion receipt")
	}
	return receipt, nil
}
