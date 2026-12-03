// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"fmt"
	"time"

	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/jackc/pgx/v5"
)

// AuditEvent contains only the persisted fields permitted in an audit projection.
type AuditEvent struct {
	Address                    Address
	ID, OperationID, RequestID string
	SubjectID, ClientID, RPC   string
	Result                     string
	EventAt                    time.Time
	Revision                   *int64
	AssignmentGeneration       *int64
}

// ListAuditEvents reads exact, locally confirmed Environment events in a scoped snapshot.
func (s *Store) ListAuditEvents(ctx context.Context, address Address, after *pagetoken.Cursor, limit int) ([]AuditEvent, error) {
	const selectEvents = `SELECT a.event_id::text, a.operation_id, a.request_id, r.committed_at,
		r.subject_id, r.client_id, r.rpc, r.result, r.revision,
		CASE r.rpc
			WHEN '` + AssignControllerRPC + `' THEN (pg_catalog.to_jsonb(r)->>'assignment_generation')::bigint
			WHEN '` + ReportAssignmentBarrierRPC + `' THEN (pg_catalog.to_jsonb(r)->>'barrier_generation')::bigint
			WHEN '` + ReportStatusRPC + `' THEN (pg_catalog.to_jsonb(r)->>'status_generation')::bigint
		END,
		a.account_id, a.project_id, a.application_id, a.environment_id
		FROM iori.operation_receipts AS r JOIN iori.audit_events AS a
		USING (account_id, project_id, application_id, environment_id, operation_id)
		WHERE (r.account_id, r.project_id, r.application_id, r.environment_id) = ($1, $2, $3, $4)
		AND ((r.audience = $5 AND r.rpc = ANY($6)) OR (r.audience = $7 AND r.rpc = ANY($8)))`
	const afterEvent = ` AND r.committed_at <= $10 AND (r.committed_at, a.event_id) < ($10, $11::text::uuid)`
	const order = ` ORDER BY r.committed_at DESC, a.event_id DESC LIMIT $9`
	query := selectEvents
	rpcs := []string{CreateApplicationRPC, CreateEnvironmentRPC, ConfirmEnvironmentRPC, ReplaceSpecRPC, AssignControllerRPC}
	args := append(address.args(), PublicAudience, rpcs, PrivateAudience, []string{ReportAssignmentBarrierRPC, ReportStatusRPC}, limit)
	if after != nil {
		query += afterEvent
		args = append(args, after.CreatedAt, after.ID)
	}
	query += order

	var events []AuditEvent
	err := s.protected(ctx, address, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		if err := requireConfirmedReadEnvironment(ctx, tx, address); err != nil {
			return false, err
		}
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return false, fmt.Errorf("query environment audit: %w", err)
		}
		events, err = pgx.CollectRows(rows, scanAuditEvent)
		if err != nil {
			return false, fmt.Errorf("read environment audit: %w", err)
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return events, nil
}

func scanAuditEvent(row pgx.CollectableRow) (AuditEvent, error) {
	var event AuditEvent
	err := row.Scan(&event.ID, &event.OperationID, &event.RequestID, &event.EventAt,
		&event.SubjectID, &event.ClientID, &event.RPC, &event.Result, &event.Revision, &event.AssignmentGeneration,
		&event.Address.AccountID, &event.Address.ProjectID, &event.Address.ApplicationID, &event.Address.EnvironmentID)
	return event, err
}
