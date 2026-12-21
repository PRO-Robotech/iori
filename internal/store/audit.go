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
	const receiptEvents = `SELECT a.event_id AS audit_id, a.operation_id, a.request_id, r.committed_at AS event_at,
		r.subject_id, r.client_id, r.rpc, r.result, r.revision,
		CASE r.rpc
			WHEN '` + AssignControllerRPC + `' THEN r.assignment_generation
			WHEN '` + ReportAssignmentBarrierRPC + `' THEN r.barrier_generation
			WHEN '` + ReportStatusRPC + `' THEN r.status_generation
		END AS assignment_generation,
		a.account_id, a.project_id, a.application_id, a.environment_id
		FROM iori.operation_receipts AS r JOIN iori.audit_events AS a
		USING (account_id, project_id, application_id, environment_id, operation_id)
		WHERE (r.account_id, r.project_id, r.application_id, r.environment_id) = ($1, $2, $3, $4)
		AND ((r.audience = $5 AND r.rpc = ANY($6)) OR (r.audience = $7 AND r.rpc = ANY($8)))`
	const vaultEvents = `
		UNION ALL
		SELECT w.audit_id, COALESCE(w.close_operation_id, w.operation_id), w.request_id, w.committed_at,
			COALESCE(w.close_subject_id, w.subject_id), COALESCE(w.close_client_id, w.client_id),
			CASE WHEN w.state = 'CLOSED' THEN '` + CloseVaultIntentRPC + `'
				ELSE '` + vaultRPCPrefix + `' || initcap(w.kind) || 'Service.' || initcap(w.action) END,
			CASE WHEN w.state = 'CLOSED' THEN 'closed' ELSE w.action || 'd' END, NULL, NULL,
			w.account_id, w.project_id, w.application_id, w.environment_id
		FROM iori.vault_intents AS w
		WHERE (w.account_id, w.project_id, w.application_id, w.environment_id) = ($1, $2, $3, $4)
			AND w.state <> 'PENDING'
		UNION ALL
		SELECT a.audit_id, '', a.request_id, a.event_at, a.subject_id, a.client_id,
			CASE WHEN a.kind = 'secret' THEN '` + vaultRPCPrefix + `SecretService.ReadValue'
				ELSE '` + vaultRPCPrefix + `ConfigService.Get' END,
			'read', NULL, NULL, a.account_id, a.project_id, a.application_id, a.environment_id
		FROM iori.vault_read_audit AS a
		WHERE (a.account_id, a.project_id, a.application_id, a.environment_id) = ($1, $2, $3, $4)`
	const selectEvents = `SELECT audit_id::text, operation_id, request_id, event_at, subject_id, client_id,
		rpc, result, revision, assignment_generation, account_id, project_id, application_id, environment_id FROM events`
	const afterEvent = ` WHERE event_at <= $10 AND (event_at, audit_id) < ($10, $11::text::uuid)`
	const order = ` ORDER BY event_at DESC, events.audit_id DESC LIMIT $9`
	rpcs := []string{CreateApplicationRPC, CreateEnvironmentRPC, ConfirmEnvironmentRPC, ReplaceSpecRPC, AssignControllerRPC}
	args := append(address.args(), PublicAudience, rpcs, PrivateAudience, []string{ReportAssignmentBarrierRPC, ReportStatusRPC}, limit)
	if after != nil {
		args = append(args, after.CreatedAt, after.ID)
	}

	var events []AuditEvent
	err := s.protected(ctx, address, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		if err := requireConfirmedReadEnvironment(ctx, tx, address); err != nil {
			return false, err
		}
		// Both sources are required. A partial audit page is indistinguishable
		// from missing events to a caller following a pagination cursor.
		query := `WITH events AS (` + receiptEvents + vaultEvents + `) ` + selectEvents
		if after != nil {
			query += afterEvent
		}
		rows, err := tx.Query(ctx, query+order, args...)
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
