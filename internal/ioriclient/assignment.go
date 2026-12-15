// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"math"
	"net/http"
	"strings"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/gowebpki/jcs"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const assignmentReceiptType = "type.googleapis.com/kacho.cloud.iori.v1.AssignmentReceipt"

type AssignmentInput struct {
	EnvironmentID       string `json:"environmentId"`
	ControllerSubjectID string `json:"controllerSubjectId"`
	ExpectedGeneration  int64  `json:"expectedGeneration"`
}

type AssignmentWrite struct {
	input AssignmentInput
	path  string
	body  []byte
}

func PrepareAssignment(input AssignmentInput) (AssignmentWrite, error) {
	if !environmentID.MatchString(input.EnvironmentID) || !kanameID.MatchString(input.ControllerSubjectID) ||
		input.ExpectedGeneration < 0 || input.ExpectedGeneration == math.MaxInt64 {
		return AssignmentWrite{}, inputError("invalid Iori assignment target, controller or generation")
	}
	request := &ioriv1.AssignmentInput{
		ControllerSubjectId: input.ControllerSubjectID,
		ExpectedGeneration:  proto.Int64(input.ExpectedGeneration),
	}
	raw, err := protojson.Marshal(request)
	if err != nil {
		return AssignmentWrite{}, inputError("cannot encode the Iori assignment")
	}
	body, err := jcs.Transform(raw)
	if err != nil {
		return AssignmentWrite{}, inputError("cannot encode the Iori assignment")
	}
	return AssignmentWrite{input: input, path: environmentsPath + input.EnvironmentID + ":assignController", body: body}, nil
}

func (w AssignmentWrite) Input() AssignmentInput { return w.input }
func (w AssignmentWrite) Path() string           { return w.path }
func (w AssignmentWrite) Body() []byte           { return w.body }

func (c *Client) AssignController(ctx context.Context, write AssignmentWrite, key string) (*operation.Operation, ResponseMeta, error) {
	if write.path == "" || !idempotency.MatchString(key) {
		return nil, ResponseMeta{}, inputError("invalid Iori assignment or idempotency key")
	}
	raw, meta, err := c.do(ctx, http.MethodPost, write.path, nil, write.body, key)
	if err != nil {
		return nil, meta, err
	}
	op, err := readOperation(raw)
	if err != nil {
		return nil, meta, ambiguousMutation()
	}
	return op, meta, nil
}

func (w AssignmentWrite) DecodeReceipt(op *operation.Operation, subjectID string) (*ioriv1.AssignmentReceipt, error) {
	receipt, err := parseAssignmentReceipt(op)
	if err != nil {
		return nil, err
	}
	kind, subject, ok := strings.Cut(subjectID, ":")
	if w.path == "" || !ok || op.GetPrincipalType() != kind || op.GetPrincipalId() != subject ||
		receipt.GetAddress().GetEnvironmentId() != w.input.EnvironmentID || receipt.GetGeneration() != w.input.ExpectedGeneration+1 {
		return nil, protocolError("Iori assignment receipt does not match the original request")
	}
	return receipt, nil
}

func parseAssignmentReceipt(op *operation.Operation) (*ioriv1.AssignmentReceipt, error) {
	invalid := protocolError("invalid Iori controller assignment receipt")
	kind := op.GetPrincipalType()
	if !validOperationEnvelope(op) || (kind != "user" && kind != "service_account") ||
		!kanameID.MatchString(op.GetPrincipalId()) || op.GetCreatedBy() != op.GetPrincipalId() ||
		op.GetResponse().GetTypeUrl() != assignmentReceiptType {
		return nil, invalid
	}
	receipt := new(ioriv1.AssignmentReceipt)
	if op.GetResponse().UnmarshalTo(receipt) != nil || !completeAddress(receipt.GetAddress()) ||
		receipt.GetGeneration() <= 0 || receipt.GetResult() != "requested" || receipt.GetCommittedAt().CheckValid() != nil {
		return nil, invalid
	}
	at := receipt.GetCommittedAt().AsTime()
	if !at.Equal(op.GetCreatedAt().AsTime()) || !at.Equal(op.GetModifiedAt().AsTime()) {
		return nil, invalid
	}
	return receipt, nil
}
