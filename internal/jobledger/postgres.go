// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

// Postgres is the Job owner's WAL-protected name ledger.
type Postgres struct {
	pool                 *pgxpool.Pool
	authority            store.WALAuthority
	podAdmissionVerified bool
}

var _ Journal = (*Postgres)(nil)
var _ fenceDispatchJournal = (*Postgres)(nil)

type postgresGate struct {
	Gate
	fenceReadyAt *time.Time
	permit       OpeningPermit
}

const runKeyColumns = `installation_id, environment_id, component_id, run_key`
const runKeyPredicate = `installation_id = $1 AND environment_id = $2 AND component_id = $3 AND run_key = $4`
const ticketColumns = runKeyColumns + `, account_id, project_id, application_id, owner_id, target_id,
	generation, revision, targets_digest, controller_id, definition_digest, change_digest, image_digest,
	cluster_id, object_namespace, namespace_uid, object_name, run_marker, fence_marker`
const insertRun = `INSERT INTO iori_job_ledger.runs (` + ticketColumns + `, base_policy_generation)
	VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23)`
const insertPolicyRun = `INSERT INTO iori_job_ledger.runs (` + ticketColumns + `, ` + policyColumns + `, trusted_manifest_digest, trusted_usable_until)
	VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30)`
const entryColumns = ticketColumns + `, state, object_uid, fence_claimed, fence_dispatch_audit_id::text,
	fence_dispatch_generation, fence_dispatch_revision, fence_dispatch_targets_digest, fence_dispatch_controller_id, ` +
	policyColumns + `, trusted_manifest_digest, trusted_usable_until`
const gateKeyColumns = `installation_id, environment_id, target_id`
const gateKeyPredicate = `installation_id = $1 AND environment_id = $2 AND target_id = $3`
const scopedRunPredicate = gateKeyPredicate + ` AND owner_id = $4 AND account_id = $5 AND project_id = $6 AND application_id = $7`
const gateEpochPredicate = scopedRunPredicate + ` AND generation = $8 AND revision = $9 AND targets_digest = $10 AND controller_id = $11`
const gateColumns = gateKeyColumns + `, owner_id, account_id, project_id, application_id,
	generation, revision, targets_digest, controller_id, is_open`
const pendingRunPredicate = `state IN ('reserved', 'created') AND NOT EXISTS (
	SELECT FROM iori_job_ledger.outcomes AS outcome
	WHERE (outcome.installation_id, outcome.environment_id, outcome.component_id, outcome.run_key) =
	      (runs.installation_id, runs.environment_id, runs.component_id, runs.run_key)
	AND (runs.trusted_policy_generation IS NULL OR outcome.runtime_image_digest = runs.trusted_manifest_digest)
)`

const maxPostgresPending = 1024

func (s *Postgres) transaction(ctx context.Context, access pgx.TxAccessMode, apply func(pgx.Tx) error) error {
	isolation := pgx.ReadCommitted
	withWAL := store.WithWAL
	if access == pgx.ReadOnly {
		isolation = pgx.RepeatableRead
		withWAL = store.WithWALLocalFlush
	}
	var rejected error
	err := withWAL(ctx, s.pool, s.authority, isolation, access, func(tx pgx.Tx) (bool, error) {
		err := apply(tx)
		// These outcomes depend on committed state too. All rejection paths
		// precede any mutation, and only a confirmed snapshot may report them.
		if errors.Is(err, ErrConflict) || errors.Is(err, ErrStale) || errors.Is(err, ErrDenied) {
			rejected = err
			return true, nil
		}
		return true, err
	})
	if err != nil {
		return fmt.Errorf("%w: Job ledger transaction: %w", ErrUnavailable, err)
	}
	return rejected
}

// Read returns the immutable ticket and current observation for a logical run.
func (s *Postgres) Read(ctx context.Context, key Key) (*Entry, error) {
	if !key.valid() {
		return nil, ErrInvalid
	}
	var result *Entry
	err := s.transaction(ctx, pgx.ReadOnly, func(tx pgx.Tx) error {
		var err error
		result, err = readPostgresEntry(ctx, tx, key, false)
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Reserve grants a physical run dispatch only to the newly committed and
// WAL-confirmed ticket. Exact replays reuse the durable entry.
func (s *Postgres) Reserve(ctx context.Context, ticket Ticket, admission PolicyAdmission) (Entry, bool, error) {
	if !ticket.valid() {
		return Entry{}, false, ErrInvalid
	}
	var result Entry
	var inserted bool
	err := s.transaction(ctx, pgx.ReadWrite, func(tx pgx.Tx) error {
		if err := lockPostgresScope(ctx, tx, ticket.Scope); err != nil {
			return err
		}
		current, err := readPostgresEntry(ctx, tx, ticket.Key, false)
		if err != nil {
			return err
		}
		if current != nil {
			if current.Ticket != ticket {
				return ErrConflict
			}
			result = *current
			return nil
		}
		gate, err := readPostgresGateRecord(ctx, tx, ticket.Scope)
		if err != nil {
			return err
		}
		if gate == nil || gate.Gate != ticket.openGate() {
			return ErrStale
		}
		if !admission.matches(gate.Gate) {
			return ErrDenied
		}
		opening := gate.permit.Admission
		if opening != (PolicyAdmission{}) {
			opening.Gate.Open = true
			if opening != admission.epoch() {
				return ErrStale
			}
		} else if admission.Trusted() || admission.ActivationBundleDigest != "" {
			return ErrStale
		}
		query := insertRun
		args := append(postgresTicketArgs(ticket), admission.PolicyGeneration)
		if admission.Trusted() || admission.ActivationBundleDigest != "" {
			query = insertPolicyRun
			args = append(postgresTicketArgs(ticket), postgresPolicyArgs(admission)...)
			if !admission.Trusted() {
				args = append(args, nil, nil)
			}
		}
		if admission.Trusted() {
			if err := checkPostgresTrustedDeadline(ctx, tx, admission.UsableUntil); err != nil {
				return err
			}
			args = append(args, admission.ManifestDigest, admission.UsableUntil)
		}
		row, err := tx.Exec(ctx, query+` ON CONFLICT DO NOTHING`, args...)
		if err != nil {
			return err
		}
		if row.RowsAffected() == 0 {
			if admission.Trusted() {
				if err := checkPostgresTrustedDeadline(ctx, tx, admission.UsableUntil); err != nil {
					return err
				}
			}
			// The logical key, physical name, or owner dispatch may be occupied.
			return ErrConflict
		}
		inserted = true
		result = Entry{Ticket: ticket, Admission: admission, State: Reserved}
		return nil
	})
	if err != nil {
		return Entry{}, false, err
	}
	return result, inserted, nil
}

func checkPostgresTrustedDeadline(ctx context.Context, tx pgx.Tx, until time.Time) error {
	var fresh bool
	if err := tx.QueryRow(ctx, `SELECT $1::timestamptz > pg_catalog.clock_timestamp()`, until).Scan(&fresh); err != nil {
		return err
	}
	if !fresh {
		return ErrStale
	}
	return nil
}

// Resolve binds the first matching observed Kubernetes identity to its exact
// reservation. Observation remains valid after the dispatch gate has advanced.
func (s *Postgres) Resolve(ctx context.Context, ticket Ticket, claim Physical) (Entry, error) {
	if !ticket.valid() || !claim.valid() {
		return Entry{}, ErrInvalid
	}
	var result Entry
	err := s.transaction(ctx, pgx.ReadWrite, func(tx pgx.Tx) error {
		current, err := readPostgresEntry(ctx, tx, ticket.Key, true)
		if err != nil {
			return err
		}
		if current == nil || current.Ticket != ticket {
			return ErrConflict
		}
		if current.State != Reserved {
			if current.Object != claim {
				return ErrConflict
			}
			result = *current
			return nil
		}
		nextState := Created
		if claim.Kind == PhysicalFence {
			if !current.FenceClaimed {
				return ErrConflict
			}
			nextState = Fenced
		}
		const query = `UPDATE iori_job_ledger.runs SET state = $5, object_uid = $6
			WHERE ` + runKeyPredicate + ` AND state = 'reserved'`
		row, err := tx.Exec(ctx, query, append(postgresRunKeyArgs(ticket.Key), string(nextState), claim.UID)...)
		if err != nil {
			return err
		}
		if row.RowsAffected() != 1 {
			return ErrUnavailable
		}
		current.State, current.Object = nextState, claim
		result = *current
		return nil
	})
	if err != nil {
		return Entry{}, err
	}
	return result, nil
}

// ClaimFence grants a single suspended Job dispatch for an older unresolved
// ticket while its exact successor is still closed.
func (s *Postgres) ClaimFence(ctx context.Context, gate Gate, ticket Ticket) (bool, error) {
	dispatch, err := s.ClaimFenceDispatch(ctx, gate, ticket)
	return dispatch != (FenceDispatch{}), err
}

// ClaimFenceDispatch commits the Audit-ID together with the exact successor
// gate and the one-time claim. No replay receives permission to send again.
func (s *Postgres) ClaimFenceDispatch(ctx context.Context, gate Gate, ticket Ticket) (FenceDispatch, error) {
	if !gate.valid() || !ticket.valid() || gate.Open || ticket.Scope != gate.Scope {
		return FenceDispatch{}, ErrInvalid
	}
	var dispatch FenceDispatch
	err := s.transaction(ctx, pgx.ReadWrite, func(tx pgx.Tx) error {
		if err := lockPostgresScope(ctx, tx, gate.Scope); err != nil {
			return err
		}
		current, err := readPostgresGate(ctx, tx, gate.Scope)
		if err != nil {
			return err
		}
		if current == nil || *current != gate || !gate.Pair.advances(ticket.Pair) {
			return ErrStale
		}
		entry, err := readPostgresEntry(ctx, tx, ticket.Key, true)
		if err != nil {
			return err
		}
		if entry == nil || entry.Ticket != ticket {
			return ErrConflict
		}
		if entry.State != Reserved || entry.FenceClaimed {
			return nil
		}
		const query = `UPDATE iori_job_ledger.runs SET fence_claimed = true, fence_dispatch_audit_id = pg_catalog.gen_random_uuid(),
			fence_dispatch_generation = $5, fence_dispatch_revision = $6, fence_dispatch_targets_digest = $7, fence_dispatch_controller_id = $8
			WHERE ` + runKeyPredicate + ` AND state = 'reserved' AND NOT fence_claimed RETURNING fence_dispatch_audit_id::text`
		args := append(postgresRunKeyArgs(ticket.Key), gate.Pair.Generation, gate.Pair.Revision, gate.Pair.TargetsDigest, gate.ControllerID)
		dispatch.Gate = gate
		if err := tx.QueryRow(ctx, query, args...).Scan(&dispatch.AuditID); err != nil {
			return err
		}
		if !dispatch.valid(ticket) {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return FenceDispatch{}, err
	}
	return dispatch, nil
}

// ReadGate returns the WAL-confirmed current scope floor, including absence.
func (s *Postgres) ReadGate(ctx context.Context, scope Scope) (*Gate, error) {
	if !scope.valid() {
		return nil, ErrInvalid
	}
	var result *Gate
	err := s.transaction(ctx, pgx.ReadOnly, func(tx pgx.Tx) error {
		var err error
		result, err = readPostgresGate(ctx, tx, scope)
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Close installs a newer generation/revision floor as closed. An exact replay
// returns the existing epoch and preserves a previously confirmed opening.
func (s *Postgres) Close(ctx context.Context, gate Gate) (Gate, error) {
	if !gate.valid() {
		return Gate{}, ErrInvalid
	}
	gate.Open = false
	err := s.transaction(ctx, pgx.ReadWrite, func(tx pgx.Tx) error {
		if err := lockPostgresScope(ctx, tx, gate.Scope); err != nil {
			return err
		}
		current, err := readPostgresGate(ctx, tx, gate.Scope)
		if err != nil {
			return err
		}
		if current != nil {
			if gate.Pair.Generation < current.Pair.Generation || gate.Pair.Revision < current.Pair.Revision {
				return ErrStale
			}
			if gate.Pair.Generation == current.Pair.Generation &&
				(gate.Pair.TargetsDigest != current.Pair.TargetsDigest || gate.ControllerID != current.ControllerID) {
				return ErrConflict
			}
			if gate.Pair == current.Pair {
				gate = *current
				return nil
			}
			const query = `UPDATE iori_job_ledger.gates
				SET generation = $4, revision = $5, targets_digest = $6, controller_id = $7, is_open = false,
					fence_ready_at = NULL, barrier_expires_at = NULL, barrier_digest = NULL
				WHERE ` + gateKeyPredicate
			row, err := tx.Exec(ctx, query, append(postgresGateKeyArgs(gate.Scope), gate.Pair.Generation,
				gate.Pair.Revision, gate.Pair.TargetsDigest, gate.ControllerID)...)
			if err == nil && row.RowsAffected() != 1 {
				return ErrUnavailable
			}
			return err
		}
		const query = `INSERT INTO iori_job_ledger.gates (` + gateColumns + `)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, false)`
		_, err = tx.Exec(ctx, query, append(postgresScopeArgs(gate.Scope), gate.Pair.Generation, gate.Pair.Revision,
			gate.Pair.TargetsDigest, gate.ControllerID)...)
		return err
	})
	if err != nil {
		return Gate{}, err
	}
	return gate, nil
}

// Open activates the exact closed and checkpointed epoch before the barrier
// deadline on the PostgreSQL primary. Once its row has been written, the
// transaction can commit and receive WAL confirmation after the deadline.
// An accepted epoch retains its evidence and exact replay remains available.
func (s *Postgres) Open(ctx context.Context, gate Gate, permit OpeningPermit) (Gate, error) {
	if !gate.valid() || gate.Open || !permit.valid() || !permit.Admission.matches(gate) {
		return Gate{}, ErrInvalid
	}
	err := s.transaction(ctx, pgx.ReadWrite, func(tx pgx.Tx) error {
		if err := lockPostgresScope(ctx, tx, gate.Scope); err != nil {
			return err
		}
		current, err := readPostgresGateRecord(ctx, tx, gate.Scope)
		if err != nil {
			return err
		}
		if current == nil || current.Pair != gate.Pair || current.ControllerID != gate.ControllerID {
			return ErrStale
		}
		if current.Open {
			if current.permit.BarrierDigest != permit.BarrierDigest || !current.permit.ExpiresAt.Equal(permit.ExpiresAt) {
				return ErrConflict
			}
			if current.permit.Admission != permit.Admission &&
				(current.permit.Admission != (PolicyAdmission{}) || permit.Admission.Trusted()) {
				return ErrConflict
			}
			return nil
		}
		var fresh bool
		if err := tx.QueryRow(ctx, `SELECT $1::timestamptz > pg_catalog.clock_timestamp()`, permit.ExpiresAt).Scan(&fresh); err != nil {
			return err
		}
		if !fresh {
			return ErrStale
		}
		if current.fenceReadyAt == nil {
			return ErrDenied
		}
		const query = `UPDATE iori_job_ledger.gates SET is_open = true, barrier_expires_at = $12, barrier_digest = $13,
				base_policy_generation = $14, trusted_policy_generation = $15, trusted_policy_id = $16,
				trusted_policy_revision = $17, trusted_policy_digest = $18, activation_bundle_digest = $19
			WHERE ` + gateEpochPredicate + ` AND NOT is_open AND fence_ready_at IS NOT NULL
			AND $12::timestamptz > pg_catalog.clock_timestamp()`
		args := append(postgresGateEpochArgs(gate), permit.ExpiresAt, permit.BarrierDigest)
		row, err := tx.Exec(ctx, query, append(args, postgresPolicyArgs(permit.Admission)...)...)
		if err != nil {
			return err
		}
		if row.RowsAffected() == 0 {
			return ErrStale
		}
		if row.RowsAffected() != 1 {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return Gate{}, err
	}
	gate.Open = true
	return gate, nil
}

// Pending returns a complete confirmed snapshot or fails closed at the scan bound.
func (s *Postgres) Pending(ctx context.Context, scope Scope) ([]Entry, error) {
	if !scope.valid() {
		return nil, ErrInvalid
	}
	var result []Entry
	err := s.transaction(ctx, pgx.ReadOnly, func(tx pgx.Tx) error {
		if _, err := readPostgresGate(ctx, tx, scope); err != nil {
			return err
		}
		const query = `SELECT ` + entryColumns + ` FROM iori_job_ledger.runs WHERE ` + scopedRunPredicate +
			` AND ` + pendingRunPredicate + ` ORDER BY component_id, run_key LIMIT $8`
		rows, err := tx.Query(ctx, query, append(postgresScopeArgs(scope), maxPostgresPending+1)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if len(result) == maxPostgresPending {
				return fmt.Errorf("%w: pending Job ledger scope exceeds %d entries", ErrUnavailable, maxPostgresPending)
			}
			entry, err := scanPostgresEntry(rows)
			if err != nil {
				return err
			}
			result = append(result, entry)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func postgresRunKeyArgs(key Key) []any {
	return []any{key.InstallationID, key.Address.EnvironmentID, key.ComponentID, key.RunKey}
}

func postgresGateKeyArgs(scope Scope) []any {
	return []any{scope.InstallationID, scope.Address.EnvironmentID, scope.TargetID}
}

func postgresScopeArgs(scope Scope) []any {
	return append(postgresGateKeyArgs(scope), scope.OwnerID, scope.Address.AccountID, scope.Address.ProjectID, scope.Address.ApplicationID)
}

func postgresGateEpochArgs(gate Gate) []any {
	return append(postgresScopeArgs(gate.Scope), gate.Pair.Generation, gate.Pair.Revision, gate.Pair.TargetsDigest, gate.ControllerID)
}

func postgresTicketArgs(ticket Ticket) []any {
	address, slot := ticket.Key.Address, ticket.Slot
	return append(postgresRunKeyArgs(ticket.Key), address.AccountID, address.ProjectID, address.ApplicationID,
		ticket.Scope.OwnerID, ticket.Scope.TargetID, ticket.Pair.Generation, ticket.Pair.Revision, ticket.Pair.TargetsDigest,
		ticket.ControllerID, ticket.DefinitionDigest, ticket.ChangeDigest, ticket.ImageDigest, slot.ClusterID, slot.Namespace,
		slot.NamespaceUID, slot.Name, ticket.RunMarker, ticket.FenceMarker)
}

func lockPostgresScope(ctx context.Context, tx pgx.Tx, scope Scope) error {
	// Lock by the canonical table key before touching gates or reservations.
	// The JSON array keeps field boundaries distinct; hash collisions only
	// serialize unrelated scopes.
	data, err := json.Marshal(postgresGateKeyArgs(scope))
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('iori_job_ledger:' || $1, 0))`, string(data))
	return err
}

func readPostgresEntry(ctx context.Context, tx pgx.Tx, key Key, lock bool) (*Entry, error) {
	query := `SELECT ` + entryColumns + ` FROM iori_job_ledger.runs WHERE ` + runKeyPredicate
	if lock {
		query += ` FOR UPDATE`
	}
	entry, err := scanPostgresEntry(tx.QueryRow(ctx, query, postgresRunKeyArgs(key)...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if entry.Ticket.Key != key {
		return nil, ErrConflict
	}
	return &entry, nil
}

func readPostgresGate(ctx context.Context, tx pgx.Tx, scope Scope) (*Gate, error) {
	current, err := readPostgresGateRecord(ctx, tx, scope)
	if current == nil || err != nil {
		return nil, err
	}
	return &current.Gate, nil
}

func readPostgresGateRecord(ctx context.Context, tx pgx.Tx, scope Scope) (*postgresGate, error) {
	const query = `SELECT ` + gateColumns + `, fence_ready_at, barrier_expires_at, barrier_digest, ` + policyColumns + `
		FROM iori_job_ledger.gates WHERE ` + gateKeyPredicate
	var gate postgresGate
	var expiresAt *time.Time
	var digest *string
	var policy postgresPolicy
	address := &gate.Scope.Address
	err := tx.QueryRow(ctx, query, postgresGateKeyArgs(scope)...).Scan(&gate.Scope.InstallationID, &address.EnvironmentID,
		&gate.Scope.TargetID, &gate.Scope.OwnerID, &address.AccountID, &address.ProjectID, &address.ApplicationID,
		&gate.Pair.Generation, &gate.Pair.Revision, &gate.Pair.TargetsDigest, &gate.ControllerID, &gate.Open,
		&gate.fenceReadyAt, &expiresAt, &digest, &policy.base, &policy.trusted, &policy.id, &policy.revision, &policy.digest, &policy.activation)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !gate.valid() {
		return nil, ErrUnavailable
	}
	if gate.Scope != scope {
		return nil, ErrConflict
	}
	closed := gate.Gate
	closed.Open = false
	admission, err := policy.admission(closed)
	if err != nil {
		return nil, err
	}
	if gate.Open {
		if gate.fenceReadyAt == nil || expiresAt == nil || digest == nil {
			return nil, ErrUnavailable
		}
		gate.permit = OpeningPermit{ExpiresAt: *expiresAt, BarrierDigest: *digest, Admission: admission}
		if !gate.permit.valid() {
			return nil, ErrUnavailable
		}
	} else if expiresAt != nil || digest != nil || admission != (PolicyAdmission{}) {
		return nil, ErrUnavailable
	}
	return &gate, nil
}

func scanPostgresEntry(row pgx.Row) (Entry, error) {
	var entry Entry
	var uid, auditID, fenceTargetsDigest, fenceControllerID *string
	var fenceGeneration, fenceRevision *int64
	var policy postgresPolicy
	ticket := &entry.Ticket
	key, slot := &ticket.Key, &ticket.Slot
	address := &key.Address
	err := row.Scan(&key.InstallationID, &address.EnvironmentID, &key.ComponentID, &key.RunKey,
		&address.AccountID, &address.ProjectID, &address.ApplicationID, &ticket.Scope.OwnerID, &ticket.Scope.TargetID,
		&ticket.Pair.Generation, &ticket.Pair.Revision, &ticket.Pair.TargetsDigest, &ticket.ControllerID,
		&ticket.DefinitionDigest, &ticket.ChangeDigest, &ticket.ImageDigest, &slot.ClusterID, &slot.Namespace, &slot.NamespaceUID,
		&slot.Name, &ticket.RunMarker, &ticket.FenceMarker, &entry.State, &uid, &entry.FenceClaimed,
		&auditID, &fenceGeneration, &fenceRevision, &fenceTargetsDigest, &fenceControllerID,
		&policy.base, &policy.trusted, &policy.id, &policy.revision, &policy.digest, &policy.activation, &policy.manifest, &policy.until)
	if err != nil {
		return Entry{}, err
	}
	ticket.Scope.InstallationID, ticket.Scope.Address = key.InstallationID, key.Address
	if !ticket.valid() {
		return Entry{}, ErrUnavailable
	}
	if auditID != nil || fenceGeneration != nil || fenceRevision != nil || fenceTargetsDigest != nil || fenceControllerID != nil {
		if !entry.FenceClaimed || auditID == nil || fenceGeneration == nil || fenceRevision == nil || fenceTargetsDigest == nil || fenceControllerID == nil {
			return Entry{}, ErrUnavailable
		}
		entry.FenceDispatch = FenceDispatch{AuditID: *auditID, Gate: Gate{Scope: ticket.Scope, ControllerID: *fenceControllerID,
			Pair: Pair{Generation: *fenceGeneration, Revision: *fenceRevision, TargetsDigest: *fenceTargetsDigest}}}
		if !entry.FenceDispatch.valid(*ticket) {
			return Entry{}, ErrUnavailable
		}
	}
	entry.Admission, err = policy.admission(ticket.openGate())
	if err != nil {
		return Entry{}, err
	}
	switch entry.State {
	case Reserved:
		if uid != nil {
			return Entry{}, ErrUnavailable
		}
		return entry, nil
	case Created:
		entry.Object.Kind = PhysicalRun
	case Fenced:
		if !entry.FenceClaimed {
			return Entry{}, ErrUnavailable
		}
		entry.Object.Kind = PhysicalFence
	default:
		return Entry{}, ErrUnavailable
	}
	if uid == nil {
		return Entry{}, ErrUnavailable
	}
	entry.Object.UID = *uid
	if !entry.Object.valid() {
		return Entry{}, ErrUnavailable
	}
	return entry, nil
}
