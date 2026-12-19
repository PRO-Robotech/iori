// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/validate/nameform"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	accountCreatePath              = "/iam/v1/accounts"
	accountCreateMetadata          = "type.googleapis.com/kaname.cloud.iam.v1.CreateAccountMetadata"
	accountCreateResponse          = "type.googleapis.com/kaname.cloud.iam.v1.Account"
	accountCreateDescriptionPrefix = "Create account "
)

var (
	// ErrKanameAccountAlreadyExists means Kaname reported that the name is taken.
	ErrKanameAccountAlreadyExists = errors.New("Kaname account name is already in use")
	// ErrKanameAccountCreateRejected means the request or the accepted operation failed definitively.
	ErrKanameAccountCreateRejected = errors.New("Kaname account creation was rejected")
	// ErrKanameAccountCreateUncertain means the POST outcome requires reconciliation.
	ErrKanameAccountCreateUncertain = errors.New("Kaname account creation outcome is unknown")
)

type KanameAccountCreateStatus string

const (
	KanameAccountCreatePending   KanameAccountCreateStatus = "pending"
	KanameAccountCreateSucceeded KanameAccountCreateStatus = "succeeded"
	KanameAccountCreateFailed    KanameAccountCreateStatus = "failed"
)

// KanameAccountCreateResult identifies the committed account and its default project.
type KanameAccountCreateResult struct {
	AccountID        string `json:"accountId"`
	DefaultProjectID string `json:"defaultProjectId"`
}

// KanameAccountCreateTicket binds the operation to the requested name and Kaname's reserved IDs.
// The resource IDs are available to callers through Result after verified success.
type KanameAccountCreateTicket struct {
	Name             string                     `json:"name"`
	OperationID      string                     `json:"operationId"`
	AccountID        string                     `json:"-"`
	DefaultProjectID string                     `json:"-"`
	Status           KanameAccountCreateStatus  `json:"status"`
	Result           *KanameAccountCreateResult `json:"result,omitempty"`
}

// ValidKanameAccountCreate validates an explicit team account name.
func ValidKanameAccountCreate(name string) bool {
	return nameform.OK(name) && !strings.HasPrefix(name, "personal-cloud-")
}

// StartKanameAccountCreate submits one self-service creation request as the verified user.
func (c *ChildRegistrationClient) StartKanameAccountCreate(ctx context.Context, subject, name string) (KanameAccountCreateTicket, error) {
	if !ValidKanameAccountCreate(name) || !validProjectCreateSubject(subject) {
		return KanameAccountCreateTicket{}, fmt.Errorf("%w: %w", ErrKanameAccountCreateRejected, inputError("invalid Kaname account name or user"))
	}
	body, err := protojson.Marshal(&iamv1.CreateAccountRequest{Name: name})
	if err != nil {
		return KanameAccountCreateTicket{}, fmt.Errorf("%w: %w", ErrKanameAccountCreateRejected, inputError("could not encode Kaname account creation"))
	}
	var op operation.Operation
	if err := c.projectRequest(ctx, http.MethodPost, accountCreatePath, nil, body, subject, projectOperationLimit, &op); err != nil {
		if errors.Is(err, ErrAmbiguous) {
			return KanameAccountCreateTicket{}, uncertainKanameAccountCreate(err)
		}
		// An interrupted exchange is ambiguous. Bare context errors occur before dispatch.
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return KanameAccountCreateTicket{}, err
		}
		return KanameAccountCreateTicket{}, fmt.Errorf("%w: %w", ErrKanameAccountCreateRejected, err)
	}
	ticket, err := verifyKanameAccountCreate(&op, subject, KanameAccountCreateTicket{Name: name})
	if err != nil && ticket.Status != KanameAccountCreateFailed {
		return ticket, uncertainKanameAccountCreate(ambiguousMutation())
	}
	return ticket, err
}

// PollKanameAccountCreate reads the same operation using the coordinates previously issued by Kaname.
func (c *ChildRegistrationClient) PollKanameAccountCreate(ctx context.Context, subject string, ticket KanameAccountCreateTicket) (KanameAccountCreateTicket, error) {
	if !ValidKanameAccountCreate(ticket.Name) || !validProjectCreateSubject(subject) ||
		!ids.IsValid(ticket.OperationID, "iop") || !ids.IsValid(ticket.AccountID, "acc") || !ids.IsValid(ticket.DefaultProjectID, "prj") ||
		ticket.Result != nil || (ticket.Status != "" && ticket.Status != KanameAccountCreatePending) {
		return KanameAccountCreateTicket{}, inputError("invalid Kaname account create ticket or user")
	}
	verified, err := c.readKanameAccountCreate(ctx, subject, ticket)
	if err != nil && verified.Status != KanameAccountCreateFailed {
		return ticket, err
	}
	return verified, err
}

// GetKanameAccountCreate reads a single account creation operation owned by the verified user.
func (c *ChildRegistrationClient) GetKanameAccountCreate(ctx context.Context, subject, operationID string) (KanameAccountCreateTicket, error) {
	if !validProjectCreateSubject(subject) || !ids.IsValid(operationID, "iop") {
		return KanameAccountCreateTicket{}, inputError("invalid Kaname account create operation ID or user")
	}
	ticket, err := c.readKanameAccountCreate(ctx, subject, KanameAccountCreateTicket{OperationID: operationID})
	if err != nil && ticket.Status != KanameAccountCreateFailed {
		return KanameAccountCreateTicket{}, err
	}
	return ticket, err
}

func (c *ChildRegistrationClient) readKanameAccountCreate(ctx context.Context, subject string, expected KanameAccountCreateTicket) (KanameAccountCreateTicket, error) {
	var op operation.Operation
	if err := c.projectRequest(ctx, http.MethodGet, nativeKanameOperationsPath+expected.OperationID, nil, nil, subject, projectOperationLimit, &op); err != nil {
		return KanameAccountCreateTicket{}, err
	}
	return verifyKanameAccountCreate(&op, subject, expected)
}

func uncertainKanameAccountCreate(err error) error {
	return &requestError{
		message: ErrKanameAccountCreateUncertain.Error(), code: ExitCode(err),
		ambiguous: true, cause: ErrKanameAccountCreateUncertain,
	}
}

func verifyKanameAccountCreate(op *operation.Operation, subject string, expected KanameAccountCreateTicket) (KanameAccountCreateTicket, error) {
	invalid := protocolError("Kaname account create operation did not match the request")
	var metadata iamv1.CreateAccountMetadata
	name, create := strings.CutPrefix(op.GetDescription(), accountCreateDescriptionPrefix)
	if !ids.IsValid(op.GetId(), "iop") || op.GetPrincipalType() != "user" ||
		"user:"+op.GetPrincipalId() != subject || op.GetCreatedBy() != op.GetPrincipalId() ||
		!create || !ValidKanameAccountCreate(name) ||
		op.GetMetadata().GetTypeUrl() != accountCreateMetadata || op.GetMetadata().UnmarshalTo(&metadata) != nil ||
		!ids.IsValid(metadata.GetAccountId(), "acc") || !ids.IsValid(metadata.GetDefaultProjectId(), "prj") {
		return KanameAccountCreateTicket{}, invalid
	}
	if (expected.OperationID != "" && op.GetId() != expected.OperationID) ||
		(expected.Name != "" && name != expected.Name) ||
		(expected.AccountID != "" && metadata.GetAccountId() != expected.AccountID) ||
		(expected.DefaultProjectID != "" && metadata.GetDefaultProjectId() != expected.DefaultProjectID) {
		return KanameAccountCreateTicket{}, invalid
	}
	ticket := KanameAccountCreateTicket{
		Name: name, OperationID: op.GetId(), AccountID: metadata.GetAccountId(),
		DefaultProjectID: metadata.GetDefaultProjectId(), Status: KanameAccountCreatePending,
	}
	if op.GetDone() != (op.GetResult() != nil) {
		return ticket, invalid
	}
	if !op.GetDone() {
		return ticket, nil
	}
	if failure := op.GetError(); failure != nil {
		code := codes.Code(failure.GetCode())
		if code < codes.Canceled || code > codes.Unauthenticated {
			return ticket, invalid
		}
		ticket.Status = KanameAccountCreateFailed
		return ticket, kanameAccountCreateFailure(code)
	}
	var account iamv1.Account
	if op.GetResponse().GetTypeUrl() != accountCreateResponse || op.GetResponse().UnmarshalTo(&account) != nil ||
		account.GetId() != ticket.AccountID || account.GetName() != ticket.Name || account.GetOwnerUserId() != op.GetPrincipalId() {
		return ticket, invalid
	}
	ticket.Status = KanameAccountCreateSucceeded
	ticket.Result = &KanameAccountCreateResult{AccountID: ticket.AccountID, DefaultProjectID: ticket.DefaultProjectID}
	return ticket, nil
}

func kanameAccountCreateFailure(code codes.Code) error {
	exitCode := 1
	cause := ErrKanameAccountCreateRejected
	message := fmt.Sprintf("Kaname account creation failed (%s)", code)
	switch code {
	case codes.InvalidArgument, codes.FailedPrecondition, codes.OutOfRange:
		exitCode = 2
	case codes.Unauthenticated:
		exitCode = 3
	case codes.PermissionDenied:
		exitCode = 4
	case codes.NotFound:
		exitCode = 5
	case codes.AlreadyExists:
		exitCode = 6
		cause = errors.Join(cause, ErrKanameAccountAlreadyExists)
		message = ErrKanameAccountAlreadyExists.Error()
	case codes.Aborted:
		exitCode = 6
	case codes.DeadlineExceeded:
		exitCode = 9
	case codes.ResourceExhausted, codes.Unavailable:
		exitCode = 10
	}
	return &requestError{message: message, code: exitCode, cause: cause}
}
