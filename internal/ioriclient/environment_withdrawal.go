// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/envwithdrawal"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func (c *Client) PrepareEnvironmentDeletion(ctx context.Context, appID, envID, subject, key string, revision int64) (*ioriv1.EnvironmentDeletionPreparation, ResponseMeta, error) {
	if !applicationID.MatchString(appID) || !environmentID.MatchString(envID) || !registrationUser(subject) ||
		!idempotency.MatchString(key) || revision < 1 {
		return nil, ResponseMeta{}, inputError("invalid environment deletion request")
	}
	body, _ := protojson.Marshal(&ioriv1.PrepareEnvironmentDeletionInput{ApplicationId: appID, ExpectedRevision: revision})
	raw, meta, err := c.doRequest(ctx, http.MethodPost, environmentsPath+envID+":prepareDeletion", nil, body, key, nil, subject)
	if err != nil {
		return nil, meta, err
	}
	reply := new(ioriv1.EnvironmentDeletionPreparation)
	if wireJSON.Unmarshal(raw, reply) != nil || !completeAddress(reply.GetEnvironment()) ||
		reply.GetEnvironment().GetApplicationId() != appID || reply.GetEnvironment().GetEnvironmentId() != envID ||
		reply.GetRevision() != revision || !ids.IsValid(reply.GetOperationId(), "ior") ||
		(reply.GetCompleted() && reply.GetWithdrawalPermit() != "") ||
		(!reply.GetCompleted() && !validWithdrawalProof(reply.GetWithdrawalPermit())) {
		return nil, meta, ambiguousMutation()
	}
	return reply, meta, nil
}

func (c *Client) CompleteEnvironmentDeletion(ctx context.Context, request *ioriv1.EnvironmentDeletionPreparation, subject, key, receipt string) (*operation.Operation, ResponseMeta, error) {
	addr := request.GetEnvironment()
	if !completeAddress(addr) || !ids.IsValid(request.GetOperationId(), "ior") || !registrationUser(subject) ||
		request.GetRevision() < 1 || !idempotency.MatchString(key) {
		return nil, ResponseMeta{}, inputError("invalid environment withdrawal")
	}
	if request.GetCompleted() {
		result, meta, err := c.GetOperation(ctx, request.GetOperationId())
		if err == nil && !matchesRetiredEnvironment(result, request, subject) {
			err = protocolError("Iori did not confirm the same environment deletion")
		}
		return result, meta, err
	}
	if !validWithdrawalProof(receipt) {
		return nil, ResponseMeta{}, inputError("invalid environment withdrawal receipt")
	}
	body, _ := protojson.Marshal(&ioriv1.CompleteEnvironmentDeletionInput{
		ApplicationId: addr.GetApplicationId(), ExpectedRevision: request.GetRevision(), WithdrawalReceipt: receipt,
	})
	raw, meta, err := c.doRequest(ctx, http.MethodPost, environmentsPath+addr.GetEnvironmentId()+":completeDeletion", nil, body, key, nil, subject)
	if err != nil {
		return nil, meta, err
	}
	result, err := readOperation(raw)
	if err != nil || !matchesRetiredEnvironment(result, request, subject) {
		return nil, meta, ambiguousMutation()
	}
	return result, meta, nil
}

func matchesRetiredEnvironment(result *operation.Operation, request *ioriv1.EnvironmentDeletionPreparation, subject string) bool {
	receipt, err := parseEnvironmentDeletionReceipt(result)
	addr := request.GetEnvironment()
	env := receipt.GetEnvironment()
	return err == nil && receipt.GetResult() == "retired" && receipt.GetRevision() == request.GetRevision() &&
		result.GetId() == request.GetOperationId() && "user:"+result.GetPrincipalId() == subject &&
		env.GetEnvironmentId() == addr.GetEnvironmentId() && env.GetApplicationId() == addr.GetApplicationId() &&
		env.GetAccountId() == addr.GetAccountId() && env.GetProjectId() == addr.GetProjectId()
}

func validWithdrawalProof(proof string) bool {
	return len(proof) <= envwithdrawal.MaxProofBytes && compactJWT.MatchString(proof)
}

func (c *ChildRegistrationClient) WithdrawIoriEnvironment(ctx context.Context, request *ioriv1.EnvironmentDeletionPreparation, subject string) (string, ResponseMeta, error) {
	env := request.GetEnvironment()
	if !completeAddress(env) || !ids.IsValid(request.GetOperationId(), "ior") || request.GetRevision() < 1 ||
		!validWithdrawalProof(request.GetWithdrawalPermit()) {
		return "", ResponseMeta{}, inputError("invalid Iori environment withdrawal permit")
	}
	ctx, cancel := context.WithTimeout(ctx, defaultRequestTimeout)
	defer cancel()
	credential, err := c.nativeKanameCredential(ctx, subject)
	if err != nil {
		return "", ResponseMeta{}, err
	}
	body, _ := json.Marshal(struct {
		ProjectID string `json:"projectId"`
		Permit    string `json:"permit"`
	}{env.GetProjectId(), request.GetWithdrawalPermit()})
	path := "/iam/v1/childRegistrations/iori/environments/" + env.GetEnvironmentId() + ":withdraw"
	raw, meta, err := nativeKanameRequestJSONWithOrigin(ctx, c.origin, c.transport, http.MethodPost,
		path, body, credential.Bearer, c.origin.String(), 8192)
	if err != nil {
		return "", meta, err
	}
	var reply struct {
		OperationID string `json:"operationId"`
		Receipt     string `json:"receipt"`
	}
	if json.Unmarshal(raw, &reply) != nil || reply.OperationID != request.GetOperationId() ||
		!validWithdrawalProof(reply.Receipt) {
		return "", meta, ambiguousMutation()
	}
	return reply.Receipt, meta, nil
}

func canonicalDeletionRevision(raw json.RawMessage, receipt *ioriv1.EnvironmentDeletionReceipt) bool {
	if receipt.GetResult() == "discarded" {
		return len(raw) == 0 && receipt.Revision == nil
	}
	return string(raw) == strconv.Quote(strconv.FormatInt(receipt.GetRevision(), 10))
}
