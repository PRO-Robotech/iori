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
	projectCreatePath              = "/iam/v1/projects"
	projectCreateMetadata          = "type.googleapis.com/kaname.cloud.iam.v1.CreateProjectMetadata"
	projectCreateResponse          = "type.googleapis.com/kaname.cloud.iam.v1.Project"
	projectCreateDescriptionPrefix = "Create project "
)

var (
	// ErrKanameProjectAlreadyExists means Kaname returned a terminal AlreadyExists status.
	ErrKanameProjectAlreadyExists = errors.New("Kaname project name is already in use in this account")
	// ErrKanameProjectCreateRejected means the request or the accepted operation failed definitively.
	ErrKanameProjectCreateRejected = errors.New("Kaname project creation was rejected")
	// ErrKanameProjectCreateUncertain means the POST outcome requires reconciliation.
	ErrKanameProjectCreateUncertain = errors.New("Kaname project creation outcome is unknown")
)

type KanameProjectCreateStatus string

const (
	KanameProjectCreatePending   KanameProjectCreateStatus = "pending"
	KanameProjectCreateSucceeded KanameProjectCreateStatus = "succeeded"
	KanameProjectCreateFailed    KanameProjectCreateStatus = "failed"
)

// KanameProjectCreateTicket binds a Kaname operation to the requested account and name.
// ProjectID is reserved by Kaname. Result is available only after verified success.
type KanameProjectCreateTicket struct {
	AccountID   string                    `json:"accountId"`
	Name        string                    `json:"name"`
	OperationID string                    `json:"operationId"`
	ProjectID   string                    `json:"projectId"`
	Status      KanameProjectCreateStatus `json:"status"`
	Result      *KanameProject            `json:"result,omitempty"`
}

// ValidKanameProjectCreate validates the explicit name and owning account used by Iori.
func ValidKanameProjectCreate(accountID, name string) bool {
	return ids.IsValid(accountID, "acc") && nameform.OK(name)
}

// StartKanameProjectCreate submits one creation request as the verified user.
func (c *ChildRegistrationClient) StartKanameProjectCreate(ctx context.Context, subject, accountID, name string) (KanameProjectCreateTicket, error) {
	if !ValidKanameProjectCreate(accountID, name) || !validProjectCreateSubject(subject) {
		return KanameProjectCreateTicket{}, fmt.Errorf("%w: %w", ErrKanameProjectCreateRejected, inputError("invalid Kaname project create account, name, or user"))
	}
	body, err := protojson.Marshal(&iamv1.CreateProjectRequest{AccountId: accountID, Name: name})
	if err != nil {
		return KanameProjectCreateTicket{}, fmt.Errorf("%w: %w", ErrKanameProjectCreateRejected, inputError("could not encode Kaname project creation"))
	}
	var op operation.Operation
	if err := c.projectRequest(ctx, http.MethodPost, projectCreatePath, nil, body, subject, projectOperationLimit, &op); err != nil {
		if errors.Is(err, ErrAmbiguous) {
			return KanameProjectCreateTicket{}, uncertainKanameProjectCreate(err)
		}
		// projectRequest marks an interrupted round-trip as ambiguous.
		// A bare context error here occurred before that first exchange.
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return KanameProjectCreateTicket{}, err
		}
		return KanameProjectCreateTicket{}, fmt.Errorf("%w: %w", ErrKanameProjectCreateRejected, err)
	}
	ticket, err := verifyKanameProjectCreate(&op, subject, KanameProjectCreateTicket{AccountID: accountID, Name: name})
	if err != nil && ticket.Status != KanameProjectCreateFailed {
		return ticket, uncertainKanameProjectCreate(ambiguousMutation())
	}
	return ticket, err
}

// PollKanameProjectCreate reads the same operation using the coordinates previously issued by Kaname.
func (c *ChildRegistrationClient) PollKanameProjectCreate(ctx context.Context, subject string, ticket KanameProjectCreateTicket) (KanameProjectCreateTicket, error) {
	if !ValidKanameProjectCreate(ticket.AccountID, ticket.Name) || !validProjectCreateSubject(subject) ||
		!ids.IsValid(ticket.OperationID, "iop") || !ids.IsValid(ticket.ProjectID, "prj") || ticket.Result != nil ||
		(ticket.Status != "" && ticket.Status != KanameProjectCreatePending) {
		return KanameProjectCreateTicket{}, inputError("invalid Kaname project create ticket or user")
	}
	verified, err := c.readKanameProjectCreate(ctx, subject, ticket)
	if err != nil && verified.Status != KanameProjectCreateFailed {
		return ticket, err
	}
	return verified, err
}

// GetKanameProjectCreate reads a single project creation operation owned by the verified user.
func (c *ChildRegistrationClient) GetKanameProjectCreate(ctx context.Context, subject, operationID string) (KanameProjectCreateTicket, error) {
	if !validProjectCreateSubject(subject) || !ids.IsValid(operationID, "iop") {
		return KanameProjectCreateTicket{}, inputError("invalid Kaname project create operation ID or user")
	}
	ticket, err := c.readKanameProjectCreate(ctx, subject, KanameProjectCreateTicket{OperationID: operationID})
	if err != nil && ticket.Status != KanameProjectCreateFailed {
		return KanameProjectCreateTicket{}, err
	}
	return ticket, err
}

func (c *ChildRegistrationClient) readKanameProjectCreate(ctx context.Context, subject string, expected KanameProjectCreateTicket) (KanameProjectCreateTicket, error) {
	var op operation.Operation
	if err := c.projectRequest(ctx, http.MethodGet, nativeKanameOperationsPath+expected.OperationID, nil, nil, subject, projectOperationLimit, &op); err != nil {
		return KanameProjectCreateTicket{}, err
	}
	return verifyKanameProjectCreate(&op, subject, expected)
}

func validProjectCreateSubject(subject string) bool {
	id, ok := strings.CutPrefix(subject, "user:")
	return ok && ids.IsValid(id, "usr")
}

func uncertainKanameProjectCreate(err error) error {
	return &requestError{
		message: ErrKanameProjectCreateUncertain.Error(), code: ExitCode(err),
		ambiguous: true, cause: ErrKanameProjectCreateUncertain,
	}
}

func verifyKanameProjectCreate(op *operation.Operation, subject string, expected KanameProjectCreateTicket) (KanameProjectCreateTicket, error) {
	invalid := protocolError("Kaname project create operation did not match the request")
	var metadata iamv1.CreateProjectMetadata
	// The pinned Kaname operation stores the project name in its description
	// and the owning account and reserved project ID in typed metadata.
	name, create := strings.CutPrefix(op.GetDescription(), projectCreateDescriptionPrefix)
	if !ids.IsValid(op.GetId(), "iop") || op.GetPrincipalType() != "user" ||
		"user:"+op.GetPrincipalId() != subject || op.GetCreatedBy() != op.GetPrincipalId() ||
		!create || op.GetMetadata().GetTypeUrl() != projectCreateMetadata || op.GetMetadata().UnmarshalTo(&metadata) != nil ||
		!ValidKanameProjectCreate(metadata.GetAccountId(), name) || !ids.IsValid(metadata.GetProjectId(), "prj") {
		return KanameProjectCreateTicket{}, invalid
	}
	if (expected.OperationID != "" && op.GetId() != expected.OperationID) ||
		(expected.ProjectID != "" && metadata.GetProjectId() != expected.ProjectID) ||
		(expected.AccountID != "" && (metadata.GetAccountId() != expected.AccountID || name != expected.Name)) {
		return KanameProjectCreateTicket{}, invalid
	}
	ticket := KanameProjectCreateTicket{
		AccountID: metadata.GetAccountId(), Name: name, OperationID: op.GetId(),
		ProjectID: metadata.GetProjectId(), Status: KanameProjectCreatePending,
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
		ticket.Status = KanameProjectCreateFailed
		return ticket, kanameProjectCreateFailure(code)
	}
	var project iamv1.Project
	if op.GetResponse().GetTypeUrl() != projectCreateResponse || op.GetResponse().UnmarshalTo(&project) != nil ||
		project.GetId() != ticket.ProjectID || project.GetAccountId() != ticket.AccountID || project.GetName() != ticket.Name {
		return ticket, invalid
	}
	ticket.Status = KanameProjectCreateSucceeded
	ticket.Result = &KanameProject{ID: project.GetId(), AccountID: project.GetAccountId(), Name: project.GetName()}
	return ticket, nil
}

func kanameProjectCreateFailure(code codes.Code) error {
	exitCode := 1
	cause := ErrKanameProjectCreateRejected
	message := fmt.Sprintf("Kaname project creation failed (%s)", code)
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
		cause = errors.Join(cause, ErrKanameProjectAlreadyExists)
		message = ErrKanameProjectAlreadyExists.Error()
	case codes.Aborted:
		exitCode = 6
	case codes.DeadlineExceeded:
		exitCode = 9
	case codes.ResourceExhausted, codes.Unavailable:
		exitCode = 10
	}
	return &requestError{message: message, code: exitCode, cause: cause}
}
