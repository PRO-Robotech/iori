// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/cliportal/portalroute"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

type diagnosticAuditRow struct {
	EventAt              string `json:"eventAt"`
	Action               string `json:"action"`
	Outcome              string `json:"outcome"`
	EventID              string `json:"eventId"`
	RequestID            string `json:"requestId"`
	SubjectID            string `json:"subjectId"`
	ClientID             string `json:"clientId"`
	OperationID          string `json:"operationId,omitempty"`
	Revision             int64  `json:"revision,string,omitempty"`
	AssignmentGeneration int64  `json:"assignmentGeneration,string,omitempty"`
}

type diagnosticAuditView struct {
	Items []diagnosticAuditRow `json:"items"`
	Next  string               `json:"next,omitempty"`
}

type diagnosticLogView[Event any] struct {
	Start        string  `json:"start"`
	End          string  `json:"end"`
	Limit        int     `json:"limit"`
	LimitReached bool    `json:"limitReached"`
	Events       []Event `json:"events"`
}

type diagnosticWorkloadLogRow struct {
	Timestamp string `json:"timestamp"`
	PodName   string `json:"podName"`
	Container string `json:"container"`
	Stream    string `json:"stream"`
	Message   string `json:"message"`
}

type diagnosticIngressLogRow struct {
	Timestamp     string `json:"timestamp"`
	Method        string `json:"method"`
	Status        int64  `json:"status,string"`
	DurationMS    int64  `json:"durationMs,string"`
	BytesReceived int64  `json:"bytesReceived,string"`
	BytesSent     int64  `json:"bytesSent,string"`
}

func (h *Handler) diagnosticLogs(ctx context.Context, route portalroute.Route, now time.Time, cursor string) (any, ioriclient.ResponseMeta, error) {
	if route.Scope == "events" {
		return h.diagnosticAuditEvents(ctx, route.ID, cursor)
	}
	if cursor != "" {
		return nil, ioriclient.ResponseMeta{}, errors.New("log views do not accept a page cursor")
	}
	query := ioriclient.LogQuery{Start: now.Add(-ioriclient.MaxLogWindow).Unix(), End: now.Unix(), Limit: ioriclient.MaxLogEvents}
	if route.Scope == "ingress-logs" {
		page, meta, err := h.revisions.ReadIngressLogs(ctx, route.ID, query)
		if err != nil {
			return nil, meta, err
		}
		return projectDiagnosticLogs(page, diagnosticIngressLog), meta, nil
	}

	var page *ioriclient.LogPage[ioriclient.WorkloadLogEvent]
	var meta ioriclient.ResponseMeta
	var err error
	switch route.Scope {
	case "application-logs":
		page, meta, err = h.revisions.ReadApplicationLogs(ctx, route.ID, query)
	case "build-logs":
		page, meta, err = h.revisions.ReadBuildLogs(ctx, route.ID, query)
	case "database-logs":
		page, meta, err = h.revisions.ReadDatabaseLogs(ctx, route.ID, route.Database, query)
	default:
		return nil, meta, errors.New("unsupported diagnostic log scope")
	}
	if err != nil {
		return nil, meta, err
	}
	return projectDiagnosticLogs(page, diagnosticWorkloadLog), meta, nil
}

func (h *Handler) diagnosticAuditEvents(ctx context.Context, envID, cursor string) (any, ioriclient.ResponseMeta, error) {
	size := int32(portalroute.CatalogPageSize)
	query := ioriclient.CatalogPage{Size: &size}
	if cursor != "" {
		query.Token = &cursor
	}
	page, meta, err := h.revisions.ListAuditEvents(ctx, envID, query)
	if err != nil {
		return nil, meta, err
	}
	view := diagnosticAuditView{Items: make([]diagnosticAuditRow, 0, len(page.GetAuditEvents())), Next: page.GetNextPageToken()}
	if cursor != "" && cursor == view.Next {
		return nil, meta, errCatalogScope
	}
	for _, event := range page.GetAuditEvents() {
		row := diagnosticAuditRow{
			EventAt: event.GetEventAt().AsTime().Format(time.RFC3339Nano), Action: event.GetAction(), Outcome: event.GetOutcome(),
			EventID: event.GetEventId(), RequestID: event.GetRequestId(), SubjectID: event.GetSubjectId(),
			ClientID: event.GetClientId(), OperationID: event.GetOperationId(), Revision: event.GetRevision(),
			AssignmentGeneration: event.GetAssignmentGeneration(),
		}
		view.Items = append(view.Items, row)
	}
	return view, meta, nil
}

func projectDiagnosticLogs[Event, Row any](page *ioriclient.LogPage[Event], project func(Event) Row) diagnosticLogView[Row] {
	view := diagnosticLogView[Row]{
		Start: time.Unix(page.Start, 0).UTC().Format(time.RFC3339), End: time.Unix(page.End, 0).UTC().Format(time.RFC3339),
		Limit: page.Limit, LimitReached: len(page.Events) == page.Limit, Events: make([]Row, 0, len(page.Events)),
	}
	for _, event := range page.Events {
		view.Events = append(view.Events, project(event))
	}
	return view
}

func diagnosticIngressLog(event ioriclient.IngressLogEvent) diagnosticIngressLogRow {
	return diagnosticIngressLogRow{
		Timestamp: event.Timestamp.UTC().Format(time.RFC3339Nano), Method: diagnosticLogText(event.Method),
		Status: event.Status, DurationMS: event.DurationMS, BytesReceived: event.BytesReceived, BytesSent: event.BytesSent,
	}
}

func diagnosticWorkloadLog(event ioriclient.WorkloadLogEvent) diagnosticWorkloadLogRow {
	return diagnosticWorkloadLogRow{
		Timestamp: event.Timestamp.UTC().Format(time.RFC3339Nano), PodName: diagnosticLogText(event.PodName),
		Container: event.Container, Stream: event.Stream, Message: diagnosticLogText(event.Message),
	}
}

func diagnosticLogText(value string) string {
	if strings.IndexFunc(value, func(r rune) bool { return !strconv.IsPrint(r) }) >= 0 {
		// Keep the original text legible without applying its line breaks,
		// terminal controls or invisible formatting to the display.
		return strconv.Quote(value)
	}
	return value
}
