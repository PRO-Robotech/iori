// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/iori/internal/workloadusage/contract"
)

const (
	ReportStatusRPC       = "kacho.cloud.iori.v1.InternalControllerService.ReportStatus"
	ResultAccepted        = "accepted"
	ResultAcceptedHistory = "accepted_history"
)

var (
	ErrBarrierRequired       = errors.New("assignment barrier is required")
	ErrObservationConflict   = errors.New("status sequence already identifies a different observation")
	ErrObservationOutOfOrder = errors.New("status observation is out of order")
	ErrStatusEvidenceInvalid = errors.New("status evidence is invalid")
)

// StatusRequest carries the validated observation and the facts read back from
// trusted effect owners. SQL rechecks the mutable Environment prerequisites.
type StatusRequest struct {
	Receipt                        Receipt
	RequestID, ControllerSubjectID string
	Generation, Revision, Sequence int64
	ObservedAt                     time.Time
	View                           json.RawMessage
	Complete, Terminal             bool
	Routes                         []StatusRouteEvidence
	WorkloadRetirements            []StatusWorkloadRetirementEvidence
	ProtectedTargetsDigest         string
	UsageCohorts                   []contract.Cohort
}

type StatusWorkloadRetirementEvidence struct {
	ComponentID       string    `json:"component_id"`
	ComponentKind     string    `json:"component_kind"`
	RemovedAtRevision int64     `json:"removed_at_revision"`
	SnapshotID        string    `json:"snapshot_id"`
	CoverageDigest    string    `json:"coverage_digest"`
	MeasuredAt        time.Time `json:"measured_at"`
}

type StatusRouteEvidence struct {
	RouteID                      string    `json:"route_id"`
	RouteVersion                 string    `json:"route_version"`
	SnapshotID                   string    `json:"snapshot_id"`
	RemovedAtRevision            int64     `json:"removed_at_revision"`
	InstalledFenceRevision       int64     `json:"installed_fence_revision"`
	MeasuredAt                   time.Time `json:"measured_at"`
	ActiveDestinationCount       int32     `json:"active_destination_count"`
	UnattributedDestinationCount int32     `json:"unattributed_destination_count"`
	HasPreviousGeneration        bool      `json:"has_previous_generation"`
	ServingRevisions             []int64   `json:"serving_revisions"`
}

type StatusObservation struct {
	OperationID, RequestID         string
	Generation, Revision, Sequence int64
	ObservedAt, ReceivedAt         time.Time
	View                           json.RawMessage
	Complete, Terminal             bool
	Result                         string
}

type StatusServingObservation struct {
	StatusRouteEvidence
	StatusObservation
}

type RevisionStatusState struct {
	Assignment                        AssignmentState
	Target                            *Snapshot
	Last, LastVerified, Contradiction *StatusObservation
	Routes                            []StatusServingObservation
	Usage                             *WorkloadUsageHistory
}

// FindStatusReceipt recovers exact and semantic repeats before effect-owner
// verification. A new matching key is bound to the original receipt.
func (s *Store) FindStatusReceipt(ctx context.Context, request StatusRequest) (*Receipt, error) {
	const replay = `SELECT iori.replay_status($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`
	return s.applyStatus(ctx, request.Receipt.Address, replay, statusReplayArgs(request), nil)
}

// AcceptStatus rechecks the replay and persists a new observation, any proven
// retirements, and its original private receipt and audit event together.
func (s *Store) AcceptStatus(ctx context.Context, request StatusRequest) (*Receipt, error) {
	const appendStatus = `SELECT iori.accept_status($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)`
	const appendWithRetirements = `SELECT iori.accept_status_with_workload_retirements(
		$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24)`
	routes := request.Routes
	if routes == nil {
		routes = []StatusRouteEvidence{}
	}
	view := request.View
	if view == nil {
		view = json.RawMessage("null")
	}
	args := append(statusReplayArgs(request), request.Revision, request.ObservedAt.Unix(), request.ObservedAt.Nanosecond(),
		view, request.Complete, request.Terminal, routes, request.Receipt.ID, request.Receipt.ClientID, request.RequestID)
	if len(request.WorkloadRetirements) != 0 {
		return s.applyStatus(ctx, request.Receipt.Address, appendWithRetirements,
			append(args, request.ProtectedTargetsDigest, request.WorkloadRetirements), &request)
	}
	return s.applyStatus(ctx, request.Receipt.Address, appendStatus, args, &request)
}

func statusReplayArgs(request StatusRequest) []any {
	intent := request.Receipt
	address := intent.Address
	return append(address.args(), request.ControllerSubjectID, request.Generation, request.Sequence,
		intent.SubjectID, receiptOwnerAccount(address, intent.OwnerAccountID), intent.Key, intent.RequestHash, intent.RuleVersion)
}

func (s *Store) applyStatus(ctx context.Context, address Address, statement string, args []any, accepted *StatusRequest) (*Receipt, error) {
	var receipt *Receipt
	err := s.protected(ctx, address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		var operationID *string
		if err := tx.QueryRow(ctx, statement, args...).Scan(&operationID); err != nil {
			return false, statusStoreError(err)
		}
		if operationID == nil {
			return false, nil
		}
		var err error
		receipt, err = readStatusReceipt(ctx, tx, "", append(address.args(), *operationID, ReportStatusRPC)...)
		if err == nil && receipt == nil {
			err = errors.New("accepted status operation has no receipt")
		}
		if err == nil && accepted != nil && receipt.ID == accepted.Receipt.ID && len(accepted.UsageCohorts) != 0 {
			err = writeWorkloadUsage(ctx, tx, accepted)
		}
		return receipt != nil, err
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

// GetStatusReceipt exposes a private receipt to its original controller only
// while that exact assignment generation is active and current.
func (s *Store) GetStatusReceipt(ctx context.Context, address Address, operationID, rawControllerSubjectID, ownerAccountID string) (*Receipt, error) {
	const guard = ` AND r.audience = $7 AND r.subject_kind = 'service_account'
		AND r.subject_id = 'service_account:' || $8 AND r.owner_account_id = $9
		AND EXISTS (
			SELECT 1 FROM iori.assignment_heads AS h
			JOIN iori.environments AS e USING (account_id, project_id, application_id, environment_id)
			JOIN iori.applications AS a USING (account_id, project_id, application_id)
			WHERE (h.account_id, h.project_id, h.application_id, h.environment_id) = ($1, $2, $3, $4)
			AND h.controller_subject_id = $8 AND h.active_generation = h.latest_generation
			AND h.active_generation = r.status_generation AND e.confirmed AND a.confirmed)`
	args := append(address.args(), operationID, ReportStatusRPC, PrivateAudience,
		rawControllerSubjectID, receiptOwnerAccount(address, ownerAccountID))
	var receipt *Receipt
	err := s.protected(ctx, address, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		receipt, err = readStatusReceipt(ctx, tx, guard, args...)
		return receipt != nil, err
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

func readStatusReceipt(ctx context.Context, tx pgx.Tx, guard string, args ...any) (*Receipt, error) {
	query := `SELECT ` + receiptProjection(ReportStatusRPC) + ` FROM iori.operation_receipts AS r
		WHERE (r.account_id, r.project_id, r.application_id, r.environment_id) = ($1, $2, $3, $4)
		AND r.operation_id = $5 AND r.rpc = $6` + guard
	return scanReceiptForRPC(tx.QueryRow(ctx, query, args...), ReportStatusRPC)
}

func statusStoreError(err error) error {
	var dbErr *pgconn.PgError
	if errors.As(err, &dbErr) && dbErr.Code == "23514" {
		switch dbErr.ConstraintName {
		case "status_current_controller":
			return ErrNotFound
		case "status_barrier_required":
			return ErrBarrierRequired
		case "status_receipt_key":
			return ErrIdempotencyConflict
		case "status_observation_identity":
			return ErrObservationConflict
		case "status_observation_order":
			return ErrObservationOutOfOrder
		case "status_evidence", "workload_retirement_settlement_shape":
			return ErrStatusEvidenceInvalid
		}
	}
	return fmt.Errorf("apply status observation: %w", err)
}

// ReadRevisionStatus returns the declaration, assignments, and observation
// history in one scoped snapshot. Revision zero selects the current head.
func (s *Store) ReadRevisionStatus(ctx context.Context, address Address, revision int64, evaluatedAt time.Time) (RevisionStatusState, error) {
	return s.readRevisionStatus(ctx, address, revision, evaluatedAt, false)
}

func (s *Store) readRevisionStatus(ctx context.Context, address Address, revision int64, evaluatedAt time.Time, usage bool) (RevisionStatusState, error) {
	var state RevisionStatusState
	err := s.protected(ctx, address, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		if err := requireConfirmedReadEnvironment(ctx, tx, address); err != nil {
			return false, err
		}
		var err error
		state.Assignment, err = readAssignmentState(ctx, tx, address)
		if err != nil {
			return false, err
		}
		current := state.Assignment.Current
		if revision == 0 || (current != nil && current.Revision == revision) {
			state.Target = current
		} else {
			state.Target, err = readSpecRevision(ctx, tx, address, revision)
			if err != nil {
				return false, err
			}
		}

		if state.Target != nil {
			const latest = ` AND o.revision = $5 ORDER BY o.generation DESC, o.sequence DESC LIMIT 1`
			state.Last, err = readStatusObservation(ctx, tx, latest, append(address.args(), state.Target.Revision)...)
			if err != nil {
				return false, err
			}
		}
		const latestVerified = ` AND o.complete ORDER BY o.generation DESC, o.sequence DESC LIMIT 1`
		state.LastVerified, err = readStatusObservation(ctx, tx, latestVerified, address.args()...)
		if err != nil {
			return false, err
		}
		latest, active := state.Assignment.Latest, state.Assignment.Active
		if current == nil || latest == nil || active == nil || latest.Generation != active.Generation {
			return true, nil
		}
		verified := state.LastVerified
		if verified != nil && verified.Generation == active.Generation && verified.Revision == current.Revision {
			state.Contradiction, err = readStatusContradiction(ctx, tx, address, verified, evaluatedAt)
			if err != nil {
				return false, err
			}
		}
		state.Routes, err = readStatusRoutes(ctx, tx, address, active.Generation, current.Spec)
		if err == nil && usage && state.Last != nil && state.Last.Generation == active.Generation {
			state.Usage, err = readWorkloadUsageHistory(ctx, tx, address, state.Last)
		}
		return true, err
	})
	if err != nil {
		return RevisionStatusState{}, err
	}
	return state, nil
}

const statusObservationColumns = `o.operation_id, a.request_id, o.generation, o.revision,
	o.sequence, o.observed_at, o.received_at, o.complete, o.terminal, r.result`
const statusObservationJoin = ` JOIN iori.operation_receipts AS r
	USING (account_id, project_id, application_id, environment_id, operation_id)
	JOIN iori.audit_events AS a USING (account_id, project_id, application_id, environment_id, operation_id)`

func readStatusObservation(ctx context.Context, tx pgx.Tx, filter string, args ...any) (*StatusObservation, error) {
	query := `SELECT ` + statusObservationColumns + `, o.view FROM iori.status_observations AS o` + statusObservationJoin + `
		WHERE (o.account_id, o.project_id, o.application_id, o.environment_id) = ($1,$2,$3,$4)` + filter
	var observation StatusObservation
	fields := append(statusObservationFields(&observation), &observation.View)
	err := tx.QueryRow(ctx, query, args...).Scan(fields...)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read status observation: %w", err)
	}
	observation.ObservedAt = observation.ObservedAt.UTC()
	observation.ReceivedAt = observation.ReceivedAt.UTC()
	return &observation, nil
}

func statusObservationFields(o *StatusObservation) []any {
	return []any{&o.OperationID, &o.RequestID, &o.Generation, &o.Revision, &o.Sequence,
		&o.ObservedAt, &o.ReceivedAt, &o.Complete, &o.Terminal, &o.Result}
}

func readStatusContradiction(ctx context.Context, tx pgx.Tx, address Address, verified *StatusObservation, evaluatedAt time.Time) (*StatusObservation, error) {
	// Query immutable direct contradictions independently of the per-route latest
	// display. A later sample about another route or another factual outcome
	// cannot erase an intervening contradiction to this confirmation.
	const contradiction = ` AND o.generation = $5 AND o.revision < $6 AND o.sequence > $7
		AND o.observed_at > $8::timestamptz - interval '120 seconds'
		AND EXISTS (
			SELECT 1 FROM iori.status_route_observations AS old
			JOIN iori.status_route_observations AS proof USING
				(account_id, project_id, application_id, environment_id, generation, route_id, route_version)
			WHERE (old.account_id, old.project_id, old.application_id, old.environment_id, old.generation, old.sequence) =
				(o.account_id, o.project_id, o.application_id, o.environment_id, o.generation, o.sequence)
			AND old.applicable AND old.removed_at_revision = 0
			AND (old.active_destination_count = 0 OR old.has_previous_generation OR old.serving_revisions[1] < $6)
			AND proof.sequence = $7 AND proof.applicable AND proof.removed_at_revision = 0
			AND old.measured_at > proof.measured_at
		)
		ORDER BY o.observed_at DESC LIMIT 1`
	return readStatusObservation(ctx, tx, contradiction, append(address.args(), verified.Generation, verified.Revision, verified.Sequence, evaluatedAt)...)
}

func readStatusRoutes(ctx context.Context, tx pgx.Tx, address Address, generation int64, current json.RawMessage) ([]StatusServingObservation, error) {
	const query = `WITH refs AS (
		SELECT DISTINCT (c.route ->> 'id') COLLATE pg_catalog."C" AS route_id,
			(c.route ->> 'version') COLLATE pg_catalog."C" AS route_version,
			0::bigint AS removed_at_revision
		FROM pg_catalog.jsonb_to_recordset($6::jsonb -> 'components') AS c(route jsonb)
		WHERE c.route IS NOT NULL
		UNION ALL
		SELECT route_id, route_version, removed_at_revision FROM iori.route_retirements
		WHERE (account_id, project_id, application_id, environment_id) = ($1,$2,$3,$4)
			AND restored_at_revision IS NULL AND settled_at_revision IS NULL
	)
	SELECT ` + statusObservationColumns + `, route.route_id, route.route_version, route.snapshot_id,
		route.removed_at_revision, route.installed_fence_revision, route.measured_at,
		route.active_destination_count, route.unattributed_destination_count, route.has_previous_generation, route.serving_revisions
	FROM refs
	CROSS JOIN LATERAL (
		SELECT m.* FROM iori.status_route_observations AS m
		WHERE (m.account_id, m.project_id, m.application_id, m.environment_id, m.generation) = ($1,$2,$3,$4,$5)
		AND (m.route_id, m.route_version) = (refs.route_id, refs.route_version)
		AND m.applicable AND (refs.removed_at_revision = 0 OR m.removed_at_revision IN (0, refs.removed_at_revision))
		ORDER BY m.sequence DESC LIMIT 1
	) AS route
	JOIN iori.status_observations AS o USING (account_id, project_id, application_id, environment_id, generation, sequence)` + statusObservationJoin + `
	ORDER BY route.route_id, route.route_version`
	rows, err := tx.Query(ctx, query, append(address.args(), generation, current)...)
	if err != nil {
		return nil, fmt.Errorf("query status route observations: %w", err)
	}
	routes, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (StatusServingObservation, error) {
		var route StatusServingObservation
		fields := append(statusObservationFields(&route.StatusObservation), &route.RouteID, &route.RouteVersion,
			&route.SnapshotID, &route.RemovedAtRevision, &route.InstalledFenceRevision, &route.MeasuredAt,
			&route.ActiveDestinationCount, &route.UnattributedDestinationCount, &route.HasPreviousGeneration, &route.ServingRevisions)
		err := row.Scan(fields...)
		route.ObservedAt = route.ObservedAt.UTC()
		route.ReceivedAt = route.ReceivedAt.UTC()
		route.MeasuredAt = route.MeasuredAt.UTC()
		return route, err
	})
	if err != nil {
		return nil, fmt.Errorf("read status route observations: %w", err)
	}
	return routes, nil
}
