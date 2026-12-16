// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/store"
)

const journalKey = `installation_id, account_id, project_id, application_id, environment_id, target_id`
const journalPredicate = `installation_id = $1 AND account_id = $2 AND project_id = $3 AND application_id = $4
	AND environment_id = $5 AND target_id = $6`

func journalArgs(key Key) []any {
	address := key.Address
	return []any{key.InstallationID, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID, key.TargetID, key.OwnerID}
}

// Read returns the current fence and, when requested, the latest evidence for
// the exact command ID. An absent fence or command is also WAL-confirmed.
func (s *PostgresStore) Read(ctx context.Context, key Key, commandID string) (Snapshot, error) {
	return s.read(ctx, key, commandID, true)
}

// Read confirms the observed WAL boundary without emitting a flush marker.
func (s *PostgresReader) Read(ctx context.Context, key Key, commandID string) (Snapshot, error) {
	return s.read(ctx, key, commandID, false)
}

func (s *postgresJournal) read(ctx context.Context, key Key, commandID string, flush bool) (Snapshot, error) {
	confirm := store.WithWAL
	if flush {
		confirm = store.WithWALLocalFlush
	}
	var result Snapshot
	err := confirm(ctx, s.pool, s.authority, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		result, err = readJournal(ctx, tx, key, commandID)
		return true, err
	})
	if err != nil {
		return Snapshot{}, ErrUnavailable
	}
	return result, nil
}

// LatestCommitted reads the previously installed command at an exact head.
// This also works for journals created before retirement commands supported
// scale-to-zero, since the original command marker is retained in every event.
func (s *PostgresStore) LatestCommitted(ctx context.Context, key Key, sequence int64) (*Command, error) {
	return s.latestCommitted(ctx, key, sequence, true)
}

// LatestCommitted checks the command and its exact head using read-only WAL confirmation.
func (s *PostgresReader) LatestCommitted(ctx context.Context, key Key, sequence int64) (*Command, error) {
	return s.latestCommitted(ctx, key, sequence, false)
}

func (s *postgresJournal) latestCommitted(ctx context.Context, key Key, sequence int64, flush bool) (*Command, error) {
	confirm := store.WithWAL
	if flush {
		confirm = store.WithWALLocalFlush
	}
	var result *Command
	var stale bool
	err := confirm(ctx, s.pool, s.authority, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		current, err := readJournal(ctx, tx, key, "")
		if err != nil {
			return false, err
		}
		if current.Fence == nil || current.Fence.Sequence != sequence {
			stale = true
			return true, nil
		}
		if current.Fence.LastCommand == emptyCommand {
			return true, nil
		}
		const query = `SELECT command FROM iori_workload_fence.events WHERE ` + journalPredicate + `
			AND command_state = 'committed' AND sequence <= $7 ORDER BY sequence DESC LIMIT 1`
		var raw []byte
		if err := tx.QueryRow(ctx, query, append(journalArgs(key)[:6:6], sequence)...).Scan(&raw); err != nil {
			return false, err
		}
		var command Command
		if json.Unmarshal(raw, &command) != nil || command.State != Committed || command.Patch.Command != current.Fence.LastCommand {
			return false, ErrUnavailable
		}
		result = &command
		return true, nil
	})
	if err != nil {
		return nil, ErrUnavailable
	}
	if stale {
		return nil, ErrStale
	}
	return result, nil
}

// CompareAndSwap appends one event and advances its head atomically. The owner
// lock spans all of the Environment's workload targets. Only the successful
// caller receives the newly WAL-confirmed state.
func (s *PostgresStore) CompareAndSwap(ctx context.Context, expected int64, next Fence, command *Command) (Snapshot, error) {
	if expected < 0 || expected == math.MaxInt64 || next.Sequence != expected+1 {
		return Snapshot{}, ErrInvalid
	}
	var result Snapshot
	var rejected error
	err := store.WithWAL(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		if err := lockJournalOwner(ctx, tx, next.Key); err != nil {
			return false, err
		}
		commandID := ""
		if command != nil {
			commandID = command.ID
		}
		current, err := readJournal(ctx, tx, next.Key, commandID)
		if err != nil {
			return false, err
		}
		var sequence int64
		if current.Fence != nil {
			sequence = current.Fence.Sequence
		}
		if sequence != expected {
			rejected = ErrStale
			return true, nil
		}
		if rejected = checkJournalTransition(current, next, command); rejected != nil {
			return true, nil
		}
		if next.Pending != nil {
			other, err := otherPendingJournal(ctx, tx, next.Key)
			if err != nil {
				return false, err
			}
			if other {
				rejected = ErrConflict
				return true, nil
			}
		}
		advanced, err := advanceJournal(ctx, tx, expected, next, command)
		if err != nil {
			return false, err
		}
		if !advanced {
			rejected = ErrStale
			if expected == 0 {
				// A different owner can win a logical or physical binding
				// race outside this owner's lock.
				rejected = ErrConflict
			}
			return true, nil
		}
		result, err = readJournal(ctx, tx, next.Key, commandID)
		return true, err
	})
	if err != nil {
		return Snapshot{}, ErrUnavailable
	}
	if rejected != nil {
		return Snapshot{}, rejected
	}
	return result, nil
}

func lockJournalOwner(ctx context.Context, tx pgx.Tx, key Key) error {
	// The fixed JSON array preserves exact field boundaries. A hash collision
	// can only serialize unrelated owners. The partial unique index also
	// enforces the owner's single unresolved command in PostgreSQL.
	args := journalArgs(key)
	ownerScope, err := json.Marshal(append(args[:5:5], key.OwnerID))
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('iori_workload_fence:' || $1, 0))`, string(ownerScope))
	return err
}

func readJournal(ctx context.Context, tx pgx.Tx, key Key, commandID string) (Snapshot, error) {
	const query = `WITH head AS (
		SELECT * FROM iori_workload_fence.heads WHERE ` + journalPredicate + ` AND owner_id = $7
	), selected AS (
		SELECT e.fence, h.sequence, h.pending, h.cluster_id, h.object_namespace, h.namespace_uid, h.object_name, h.object_uid
		FROM head AS h JOIN iori_workload_fence.events AS e USING (` + journalKey + `, sequence, pending)
	), evidence AS (
		SELECT e.command, e.command_state FROM head AS h
		JOIN iori_workload_fence.events AS e USING (` + journalKey + `)
		WHERE e.command_id = $8 AND e.sequence <= h.sequence ORDER BY e.sequence DESC LIMIT 1
	)
	SELECT selected.fence, selected.sequence, selected.pending, selected.cluster_id, selected.object_namespace, selected.namespace_uid,
		selected.object_name, selected.object_uid, evidence.command, evidence.command_state, clk.read_at
	FROM (SELECT pg_catalog.clock_timestamp() AS read_at) AS clk
	LEFT JOIN selected ON true LEFT JOIN evidence ON true`
	var result Snapshot
	var fenceData, commandData []byte
	var sequence *int64
	var pending *bool
	var cluster, namespace, namespaceUID, name, uid, commandState *string
	err := tx.QueryRow(ctx, query, append(journalArgs(key), commandID)...).Scan(&fenceData, &sequence, &pending,
		&cluster, &namespace, &namespaceUID, &name, &uid, &commandData, &commandState, &result.ReadAt)
	if err != nil || result.ReadAt.IsZero() || result.ReadAt.Year() < 1 || result.ReadAt.Year() > 9999 {
		return Snapshot{}, ErrUnavailable
	}
	result.ReadAt = result.ReadAt.UTC()
	if fenceData == nil {
		if commandData != nil {
			return Snapshot{}, ErrUnavailable
		}
		return result, nil
	}
	var fence Fence
	if json.Unmarshal(fenceData, &fence) != nil || fence.Key != key || fence.Sequence != *sequence || (fence.Pending != nil) != *pending ||
		fence.Object.ClusterID != *cluster || fence.Object.Namespace != *namespace || fence.Object.NamespaceUID != *namespaceUID || fence.Object.Name != *name || fence.Object.UID != *uid {
		return Snapshot{}, ErrUnavailable
	}
	result.Fence = &fence
	if commandData != nil {
		var command Command
		if json.Unmarshal(commandData, &command) != nil || command.ID != commandID || string(command.State) != *commandState {
			return Snapshot{}, ErrUnavailable
		}
		result.Command = &command
	}
	return result, nil
}

func otherPendingJournal(ctx context.Context, tx pgx.Tx, key Key) (bool, error) {
	const query = `SELECT EXISTS (SELECT 1 FROM iori_workload_fence.heads WHERE installation_id = $1 AND account_id = $2
		AND project_id = $3 AND application_id = $4 AND environment_id = $5 AND target_id <> $6 AND owner_id = $7 AND pending)`
	var pending bool
	err := tx.QueryRow(ctx, query, journalArgs(key)...).Scan(&pending)
	return pending, err
}

func advanceJournal(ctx context.Context, tx pgx.Tx, expected int64, next Fence, command *Command) (bool, error) {
	args := journalArgs(next.Key)
	pending := next.Pending != nil
	if expected == 0 {
		const bind = `INSERT INTO iori_workload_fence.heads (` + journalKey + `, owner_id, cluster_id, object_namespace, namespace_uid,
			object_name, object_uid, sequence, pending) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
			ON CONFLICT DO NOTHING RETURNING sequence`
		object := next.Object
		var inserted int64
		err := tx.QueryRow(ctx, bind, append(args, object.ClusterID, object.Namespace, object.NamespaceUID, object.Name, object.UID, next.Sequence, pending)...).Scan(&inserted)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	} else {
		const advance = `UPDATE iori_workload_fence.heads SET sequence = $9, pending = $10 WHERE ` + journalPredicate + ` AND owner_id = $7 AND sequence = $8`
		rows, err := tx.Exec(ctx, advance, append(args, expected, next.Sequence, pending)...)
		if err != nil {
			return false, err
		}
		if rows.RowsAffected() != 1 {
			return false, nil
		}
	}

	fenceData, err := encodeJournal(next)
	if err != nil {
		return false, err
	}
	var commandID, commandState *string
	var commandData []byte
	if command != nil {
		state := string(command.State)
		commandID, commandState = &command.ID, &state
		commandData, err = encodeJournal(command)
		if err != nil {
			return false, err
		}
	}
	const record = `INSERT INTO iori_workload_fence.events (` + journalKey + `, sequence, pending, fence, command_id, command_state, command)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`
	_, err = tx.Exec(ctx, record, append(args[:6:6], next.Sequence, pending, fenceData, commandID, commandState, commandData)...)
	return err == nil, err
}

func encodeJournal(value any) ([]byte, error) {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func checkJournalTransition(current Snapshot, next Fence, command *Command) error {
	if next.Pair.Generation <= 0 || next.Pair.Revision < 0 || next.Epoch < 0 ||
		(next.RouteScope != nil && !routeScopeMatchesKey(*next.RouteScope, next.Key)) {
		return ErrInvalid
	}
	switch next.State {
	case Closing, Opening, Installed, Open:
	default:
		return ErrInvalid
	}
	if (next.Pending != nil && next.State != Closing && next.State != Open) ||
		(next.TrustedAdmission != nil && (next.BaseAdmission != nil || (next.State != Opening && next.State != Open))) {
		return ErrConflict
	}
	before := current.Fence
	if before == nil {
		if next.State != Closing || next.Pending != nil || command != nil {
			return ErrInvalid
		}
		return nil
	}
	if next.Object != before.Object || !sameRouteScope(next.RouteScope, before.RouteScope) || next.Pair.Generation < before.Pair.Generation ||
		next.Pair.Revision < before.Pair.Revision || next.Epoch < before.Epoch {
		return ErrConflict
	}
	if next.State == Opening || next.State == Open {
		if !next.hasBarrier() || !next.InstalledAt.Equal(before.InstalledAt) {
			return ErrInvalid
		}
		if next.State != Open || before.State != Open {
			if !current.ReadAt.Before(next.BarrierExpiresAt) {
				return ErrStale
			}
		}
		if before.State == Opening || before.State == Open {
			if !next.BarrierExpiresAt.Equal(before.BarrierExpiresAt) || next.BarrierDigest != before.BarrierDigest {
				return ErrConflict
			}
		}
	}
	if next.Pair.Generation == before.Pair.Generation && (next.Pair.TargetsDigest != before.Pair.TargetsDigest ||
		next.ControllerIdentity != before.ControllerIdentity) {
		return ErrConflict
	}
	if err := checkAdmissionTransition(*before, next, command); err != nil {
		return err
	}
	if command == nil {
		if !sameJournalCommand(before.Pending, next.Pending) {
			return ErrInvalid
		}
		return nil
	}
	if command.ID == "" || command.Patch.Before.Object != next.Object || !validCommandRoute(next.Key, next.Object, next.RouteScope, *command) {
		return ErrInvalid
	}
	switch command.State {
	case Reserved:
		if current.Command != nil || before.Pending != nil {
			return ErrConflict
		}
		if command.Outcome != nil || command.Patch.Before.ResourceVersion == "" || command.Patch.Command == command.Patch.Before.Command ||
			before.State != Open || next.State != Open || next.Pair != before.Pair ||
			command.Pair != before.Pair || command.ControllerIdentity != before.ControllerIdentity || !sameJournalCommand(command, next.Pending) {
			return ErrInvalid
		}
		if err := checkTrustedReservation(current.ReadAt, next, *command); err != nil {
			return err
		}
	case Committed, Stopped:
		if next.Pending != nil || before.Pending == nil || current.Command == nil || current.Command.State != Reserved ||
			command.Outcome == nil || command.Outcome.Object != next.Object || !sameJournalCommand(current.Command, before.Pending) {
			return ErrInvalid
		}
		original := *command
		original.State, original.Outcome = Reserved, nil
		if !sameJournalCommand(&original, before.Pending) {
			return ErrConflict
		}
		expectedMarker := command.Patch.Command
		if command.State == Stopped {
			expectedMarker = command.Patch.Before.Command
		}
		if command.Outcome.Gate != next.Gate || command.Outcome.Command != expectedMarker ||
			command.Outcome.ResourceVersion == "" || command.Outcome.ResourceVersion == command.Patch.Before.ResourceVersion {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

// checkAdmissionTransition binds opening and a new reservation to the exact
// gate under the same journal lock as the head CAS.
func checkAdmissionTransition(before, next Fence, command *Command) error {
	reserving := command != nil && command.State == Reserved
	if next.State != Opening && !(next.State == Open && before.State == Opening) && !reserving {
		if next.State == Open && !sameAdmission(before, next) {
			return ErrStale
		}
		return nil
	}
	if !next.hasAdmission() {
		return ErrUnavailable
	}
	if before.Pair != next.Pair || before.Epoch != next.Epoch || before.ControllerIdentity != next.ControllerIdentity {
		return ErrStale
	}
	if before.State != Installed && !sameAdmission(before, next) {
		return ErrStale
	}
	return nil
}

func sameJournalCommand(a, b *Command) bool {
	left, leftErr := encodeJournal(a)
	right, rightErr := encodeJournal(b)
	return leftErr == nil && rightErr == nil && bytes.Equal(left, right)
}
