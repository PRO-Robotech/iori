// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"net/http"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ListAuditEvents reads one authorized page for the exact environment.
func (c *Client) ListAuditEvents(ctx context.Context, envID string, page CatalogPage) (*ioriv1.ListAuditEventsResponse, ResponseMeta, error) {
	if !environmentID.MatchString(envID) {
		return nil, ResponseMeta{}, inputError("invalid Iori environment ID")
	}
	query, err := page.query()
	if err != nil {
		return nil, ResponseMeta{}, err
	}
	raw, meta, err := c.do(ctx, http.MethodGet, environmentsPath+envID+"/auditEvents", query, nil, "")
	if err != nil {
		return nil, meta, err
	}
	result := new(ioriv1.ListAuditEventsResponse)
	invalid := protocolError("invalid Iori environment audit response")
	if wirejson.Validate(raw, result.ProtoReflect().Descriptor()) != nil || wireJSON.Unmarshal(raw, result) != nil ||
		!validCatalogPage(raw, "auditEvents", len(result.GetAuditEvents()), result.NextPageToken) {
		return nil, meta, invalid
	}
	events := result.GetAuditEvents()
	if page.Size != nil && *page.Size > 0 && len(events) > int(*page.Size) {
		return nil, meta, invalid
	}
	seen := make(map[string]bool, len(events))
	for _, event := range events {
		if !validAuditEvent(event, envID) || seen[event.GetEventId()] {
			return nil, meta, invalid
		}
		seen[event.GetEventId()] = true
	}
	return result, meta, nil
}

func validAuditEvent(event *ioriv1.AuditEvent, envID string) bool {
	address := event.GetAddress()
	if address.GetEnvironmentId() != envID || !completeAddress(address) ||
		!correlationID.MatchString(event.GetEventId()) || !correlationID.MatchString(event.GetRequestId()) ||
		event.GetEventAt().CheckValid() != nil || !kanameID.MatchString(event.GetSubjectId()) || !kanameID.MatchString(event.GetClientId()) ||
		event.GetEventAt().GetNanos()%1_000_000 != 0 ||
		(event.Revision != nil && event.GetRevision() <= 0) || (event.AssignmentGeneration != nil && event.GetAssignmentGeneration() <= 0) {
		return false
	}
	action, outcome := event.GetAction(), event.GetOutcome()
	if action == "ReadSecretValue" || action == "ReadConfigValues" {
		return event.GetOperationId() == "" && outcome == "read"
	}
	if !ids.IsValid(event.GetOperationId(), "ior") {
		return false
	}
	switch action {
	case "CreateApplication", "CreateEnvironment":
		return outcome == "reserved"
	case "ConfirmEnvironmentRegistration":
		return outcome == "confirmed" || outcome == "already_confirmed"
	case "ReplaceSpec":
		return event.Revision != nil && (outcome == "saved" || outcome == "already_current")
	case "AssignController":
		return event.AssignmentGeneration != nil && outcome == "requested"
	case "ReportAssignmentBarrier":
		return event.AssignmentGeneration != nil && outcome == "activated"
	case "ReportStatus":
		return event.AssignmentGeneration != nil && event.Revision != nil && (outcome == "accepted" || outcome == "accepted_history")
	case "ReadDraftAsSupport":
		return outcome == "read"
	case "CreateSecret", "CreateConfig":
		return outcome == "created"
	case "UpdateSecret", "UpdateConfig":
		return outcome == "updated"
	case "DeleteSecret", "DeleteConfig":
		return outcome == "deleted"
	case "CloseVaultIntent":
		return outcome == "closed"
	default:
		return false
	}
}
