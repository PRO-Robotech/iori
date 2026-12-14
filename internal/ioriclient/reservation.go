// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"net/http"
	"strings"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/gowebpki/jcs"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	applicationListPath               = "/iori/v1/applications"
	applicationReservationReceiptType = "type.googleapis.com/kacho.cloud.iori.v1.ApplicationReservationReceipt"
	environmentReservationReceiptType = "type.googleapis.com/kacho.cloud.iori.v1.EnvironmentReservationReceipt"
)

// ReservationInput uses the exact Kaname project or Iori application ID as the
// parent. Empty names leave their selection to the server.
type ReservationInput struct {
	ProjectID              string `json:"projectId,omitempty"`
	ApplicationID          string `json:"applicationId,omitempty"`
	Name                   string `json:"name,omitempty"`
	InitialEnvironmentName string `json:"initialEnvironmentName,omitempty"`
}

// ReservationWrite binds a validated request to its exact HTTPS path and body.
type ReservationWrite struct {
	input ReservationInput
	path  string
	body  []byte
}

func PrepareReservation(input ReservationInput) (ReservationWrite, error) {
	if (input.Name != "" && !dnsLabel.MatchString(input.Name)) ||
		(input.InitialEnvironmentName != "" && !dnsLabel.MatchString(input.InitialEnvironmentName)) {
		return ReservationWrite{}, inputError("invalid Iori reservation name")
	}
	var path string
	var request proto.Message
	switch {
	case kanameID.MatchString(input.ProjectID) && input.ApplicationID == "":
		path = applicationListPath
		payload := &ioriv1.CreateApplicationRequest{ProjectId: input.ProjectID}
		if input.Name != "" {
			payload.Name = proto.String(input.Name)
		}
		if input.InitialEnvironmentName != "" {
			payload.InitialEnvironmentName = proto.String(input.InitialEnvironmentName)
		}
		request = payload
	case applicationID.MatchString(input.ApplicationID) && input.ProjectID == "" && input.InitialEnvironmentName == "":
		path = environmentListPath
		payload := &ioriv1.CreateEnvironmentRequest{ApplicationId: input.ApplicationID}
		if input.Name != "" {
			payload.Name = proto.String(input.Name)
		}
		request = payload
	default:
		return ReservationWrite{}, inputError("invalid Iori reservation parent ID")
	}
	raw, err := protojson.Marshal(request)
	if err != nil {
		return ReservationWrite{}, inputError("cannot encode the Iori reservation")
	}
	body, err := jcs.Transform(raw)
	if err != nil {
		return ReservationWrite{}, inputError("cannot encode the Iori reservation")
	}
	return ReservationWrite{input: input, path: path, body: body}, nil
}

func (w ReservationWrite) Input() ReservationInput { return w.input }
func (w ReservationWrite) Path() string            { return w.path }
func (w ReservationWrite) Body() []byte            { return w.body }

func (c *Client) Reserve(ctx context.Context, write ReservationWrite, key string) (*operation.Operation, ResponseMeta, error) {
	if write.path == "" || !idempotency.MatchString(key) {
		return nil, ResponseMeta{}, inputError("invalid Iori reservation or idempotency key")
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

// DecodeReceipt checks that a terminal operation belongs to the authenticated
// actor and the original reservation parent, and returns the allocated address.
func (w ReservationWrite) DecodeReceipt(op *operation.Operation, subjectID string) (*ioriv1.EnvironmentAddress, error) {
	kind, id, found := strings.Cut(subjectID, ":")
	if !found || op.GetPrincipalType() != kind || op.GetPrincipalId() != id {
		return nil, protocolError("invalid Iori reservation actor")
	}
	address, err := parseReservationReceipt(op)
	if err != nil {
		return nil, err
	}
	receiptType := op.GetResponse().GetTypeUrl()
	if (w.path == applicationListPath && receiptType == applicationReservationReceiptType && address.GetProjectId() == w.input.ProjectID) ||
		(w.path == environmentListPath && receiptType == environmentReservationReceiptType && address.GetApplicationId() == w.input.ApplicationID) {
		return address, nil
	}
	return nil, protocolError("Iori reservation receipt belongs to a different parent")
}

func parseReservationReceipt(op *operation.Operation) (*ioriv1.EnvironmentAddress, error) {
	invalid := protocolError("invalid Iori reservation receipt")
	principal := op.GetPrincipalType()
	if !validOperationEnvelope(op) || !kanameID.MatchString(op.GetPrincipalId()) || op.GetCreatedBy() != op.GetPrincipalId() ||
		(principal != "user" && principal != "service_account") {
		return nil, invalid
	}
	response := op.GetResponse()
	var address *ioriv1.EnvironmentAddress
	var committedAt *timestamppb.Timestamp
	switch response.GetTypeUrl() {
	case applicationReservationReceiptType:
		receipt := new(ioriv1.ApplicationReservationReceipt)
		if response.UnmarshalTo(receipt) != nil {
			return nil, invalid
		}
		application := receipt.GetApplication()
		address, committedAt = receipt.GetInitialEnvironment(), receipt.GetCommittedAt()
		if application == nil || application.GetAccountId() != address.GetAccountId() ||
			application.GetProjectId() != address.GetProjectId() || application.GetApplicationId() != address.GetApplicationId() {
			return nil, invalid
		}
	case environmentReservationReceiptType:
		receipt := new(ioriv1.EnvironmentReservationReceipt)
		if response.UnmarshalTo(receipt) != nil {
			return nil, invalid
		}
		address, committedAt = receipt.GetEnvironment(), receipt.GetCommittedAt()
	default:
		return nil, invalid
	}
	if !completeAddress(address) || committedAt.CheckValid() != nil {
		return nil, invalid
	}
	at := committedAt.AsTime()
	if !at.Equal(op.GetCreatedAt().AsTime()) || !at.Equal(op.GetModifiedAt().AsTime()) {
		return nil, invalid
	}
	return address, nil
}
