// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const readAudit = "v_readaudit"

type AuditRepository interface {
	ListAuditEvents(context.Context, store.Address, *pagetoken.Cursor, int) ([]store.AuditEvent, error)
}

type audit struct {
	repo    AuditRepository
	cursors *CursorKeys
}

// WithAudit enables the audit read using an explicit repository and cursor keys.
func (s *Service) WithAudit(repo AuditRepository, cursors *CursorKeys) (*Service, error) {
	if repo == nil || cursors == nil {
		return nil, errors.New("environment audit requires an audit repository and cursor keys")
	}
	enabled := *s
	enabled.audit = &audit{repo: repo, cursors: cursors}
	return &enabled, nil
}

func (s *Service) AuditEnabled() bool { return s.audit != nil }

func (s *Service) ListAuditEvents(ctx context.Context, request *ioriv1.ListAuditEventsRequest) (*ioriv1.ListAuditEventsResponse, error) {
	if !s.AuditEnabled() {
		return nil, apierror.NotFound()
	}
	caller, err := publicAttempt(ctx)
	if err != nil {
		return nil, err
	}
	var token *string
	if request != nil {
		token = request.PageToken
	}
	page, err := parseCatalogPage(request.GetPageSize(), nil, token)
	if err != nil {
		return nil, err
	}
	address, err := s.authorizedReadEnvironment(ctx, caller, request.GetEnvironmentId(), readAudit)
	if err != nil {
		return nil, err
	}
	scope := newCursorScope(caller, ioriv1.EnvironmentService_ListAuditEvents_FullMethodName, address, "")
	scope.Order = "event_at,event_id:desc"
	after, err := s.audit.cursors.open(page.token, scope)
	if err != nil {
		return nil, err
	}
	if after != nil && !auditUUID(after.ID) {
		return nil, invalidCursor()
	}
	if err := s.chargeRequest(ctx, caller, address, false); err != nil {
		return nil, err
	}
	events, err := s.audit.repo.ListAuditEvents(ctx, address, after, page.size+1)
	if err != nil {
		return nil, storageError(err)
	}
	response := &ioriv1.ListAuditEventsResponse{AuditEvents: make([]*ioriv1.AuditEvent, 0, len(events))}
	for _, event := range events {
		view, err := auditEventMessage(event, address)
		if err != nil {
			return nil, err
		}
		response.AuditEvents = append(response.AuditEvents, view)
	}
	if len(events) > page.size {
		last := events[page.size-1]
		token := s.audit.cursors.seal(scope, pagetoken.Cursor{CreatedAt: last.EventAt, ID: last.ID})
		if token == "" {
			return nil, apierror.Dependency()
		}
		response.NextPageToken = &token
		response.AuditEvents = response.AuditEvents[:page.size]
	}
	return response, nil
}

func auditEventMessage(event store.AuditEvent, address store.Address) (*ioriv1.AuditEvent, error) {
	_, subject, _ := strings.Cut(event.SubjectID, ":")
	action := auditAction(event.RPC)
	at := timestamppb.New(event.EventAt)
	read := action == "ReadSecretValue" || action == "ReadConfigValues"
	validOperation := read && event.OperationID == "" && event.Result == "read" || !read && ids.IsValid(event.OperationID, "ior")
	if event.Address != address || action == "" || !auditUUID(event.ID) || !auditUUID(event.RequestID) ||
		!validOperation || !kanameIDPattern.MatchString(subject) ||
		!kanameIDPattern.MatchString(event.ClientID) || at.CheckValid() != nil {
		return nil, apierror.Dependency()
	}
	if event.RPC == store.AssignControllerRPC && (event.AssignmentGeneration == nil || *event.AssignmentGeneration <= 0 || event.Result != store.ResultRequested) {
		return nil, apierror.Dependency()
	}
	if event.RPC == store.ReportAssignmentBarrierRPC && (event.AssignmentGeneration == nil || *event.AssignmentGeneration <= 0 || event.Result != store.ResultActivated) {
		return nil, apierror.Dependency()
	}
	if event.RPC == store.ReportStatusRPC && (event.AssignmentGeneration == nil || *event.AssignmentGeneration <= 0 ||
		event.Revision == nil || *event.Revision <= 0 || (event.Result != store.ResultAccepted && event.Result != store.ResultAcceptedHistory)) {
		return nil, apierror.Dependency()
	}
	return &ioriv1.AuditEvent{
		EventId: event.ID, OperationId: event.OperationID, RequestId: event.RequestID, EventAt: at,
		SubjectId: subject, ClientId: event.ClientID, Action: action, Outcome: event.Result, Revision: event.Revision,
		AssignmentGeneration: event.AssignmentGeneration,
		Address: &ioriv1.EnvironmentAddress{
			AccountId: address.AccountID, ProjectId: address.ProjectID,
			ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID,
		},
	}, nil
}

func auditAction(rpc string) string {
	switch rpc {
	case store.CreateApplicationRPC:
		return "CreateApplication"
	case store.CreateEnvironmentRPC:
		return "CreateEnvironment"
	case store.ConfirmEnvironmentRPC:
		return "ConfirmEnvironmentRegistration"
	case store.ReplaceSpecRPC:
		return "ReplaceSpec"
	case store.AssignControllerRPC:
		return "AssignController"
	case store.ReportAssignmentBarrierRPC:
		return "ReportAssignmentBarrier"
	case store.ReportStatusRPC:
		return "ReportStatus"
	case store.VaultRPC("secret", "create"):
		return "CreateSecret"
	case store.VaultRPC("secret", "update"):
		return "UpdateSecret"
	case store.VaultRPC("secret", "delete"):
		return "DeleteSecret"
	case store.VaultRPC("config", "create"):
		return "CreateConfig"
	case store.VaultRPC("config", "update"):
		return "UpdateConfig"
	case store.VaultRPC("config", "delete"):
		return "DeleteConfig"
	case store.VaultRPC("secret", "read"):
		return "ReadSecretValue"
	case store.VaultRPC("config", "read"):
		return "ReadConfigValues"
	case store.CloseVaultIntentRPC:
		return "CloseVaultIntent"
	default:
		return ""
	}
}

func auditUUID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id.String() == value && id.Version() == 4 && id.Variant() == uuid.RFC4122
}
