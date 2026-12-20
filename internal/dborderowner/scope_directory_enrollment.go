// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	scopeEnrollmentAPILogin  = "iori_api"
	ScopeEnrollmentPageLimit = 32
)

// ScopeEnrollmentDirectory reads enrollment work from the durable registry
// with the central Iori API's existing PostgreSQL identity.
type ScopeEnrollmentDirectory struct {
	installation string
	pool         *pgxpool.Pool
	wal          store.WALAuthority
}

func NewScopeEnrollmentDirectory(installation string, pool *pgxpool.Pool, wal store.WALAuthority) (*ScopeEnrollmentDirectory, error) {
	if !jwsv1.ValidID(installation) || pool == nil || wal == nil {
		return nil, ErrInvalid
	}
	connection := pool.Config().ConnConfig
	if connection.User != scopeEnrollmentAPILogin || connection.Password != "" {
		return nil, ErrInvalid
	}
	return &ScopeEnrollmentDirectory{installation: installation, pool: pool, wal: wal}, nil
}

// CheckRuntime verifies that the central API sees the installed read-only
// functions. Each request independently binds its reads to confirmed WAL.
func (d *ScopeEnrollmentDirectory) CheckRuntime(ctx context.Context) error {
	const query = `SELECT current_user = session_user AND session_user = 'iori_api'
		AND pg_catalog.has_function_privilege(
			pg_catalog.to_regprocedure('iori_db_order.lookup_scope_directory_enrollment(text,text,text,text,text)'), 'EXECUTE')
		AND pg_catalog.has_function_privilege(
			pg_catalog.to_regprocedure('iori_db_order.list_scope_directory_enrollment_candidates(text,text,text,text,text,integer)'), 'EXECUTE')`
	var valid bool
	if err := d.pool.QueryRow(ctx, query).Scan(&valid); err != nil || !valid {
		return ErrUnavailable
	}
	return nil
}

// ListCandidates returns at most one bounded page of enrolled scope addresses
// strictly after the cursor, in PostgreSQL's C collation. The zero cursor
// starts a fresh sweep. Candidates require Resolve and an exact API target
// check before the API can return work.
func (d *ScopeEnrollmentDirectory) ListCandidates(ctx context.Context, after store.Address, limit int) ([]store.Address, error) {
	cursor := Scope{InstallationID: d.installation, Address: after}
	if ctx == nil || limit < 1 || limit > ScopeEnrollmentPageLimit || (after != (store.Address{}) && !cursor.valid()) {
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, DatabaseProviderProbeLifetime)
	defer cancel()
	const query = `SELECT account_id, project_id, application_id, environment_id
		FROM iori_db_order.list_scope_directory_enrollment_candidates($1,$2,$3,$4,$5,$6)
		ORDER BY account_id COLLATE pg_catalog."C", project_id COLLATE pg_catalog."C",
			application_id COLLATE pg_catalog."C", environment_id COLLATE pg_catalog."C"`
	var addresses []store.Address
	err := store.WithWAL(ctx, d.pool, d.wal, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		rows, err := tx.Query(ctx, query, append(scopeArgs(cursor), limit)...)
		if err != nil {
			return false, err
		}
		addresses, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.Address, error) {
			var candidate store.Address
			err := row.Scan(&candidate.AccountID, &candidate.ProjectID, &candidate.ApplicationID, &candidate.EnvironmentID)
			if err != nil || !(Scope{InstallationID: d.installation, Address: candidate}).valid() {
				return store.Address{}, ErrUnavailable
			}
			return candidate, nil
		})
		return true, err
	})
	if err != nil || ctx.Err() != nil || len(addresses) > limit {
		return nil, ErrUnavailable
	}
	return addresses, nil
}

// ScopeEnrollmentObservation is the public identity of the enrolled pair
// under the current WAL approval, with a bounded lifetime.
type ScopeEnrollmentObservation struct {
	Scope                  Scope
	OpenBaoGeneration      string
	WALGeneration          uint64
	ObservedAt, ValidUntil time.Time
}

// Resolve checks the canonical target on both sides of a WAL-confirmed SQL
// lookup. The caller's confirmation compares the exact assignment and
// federation on repeated calls. A second SQL lookup checks the pair again
// after that comparison and requires the same UUID and full WAL approval.
func (d *ScopeEnrollmentDirectory) Resolve(ctx context.Context, scope Scope, confirm ScopeDirectoryConfirm) (ScopeEnrollmentObservation, error) {
	var none ScopeEnrollmentObservation
	if ctx == nil || !scope.valid() || confirm == nil {
		return none, ErrInvalid
	}
	if scope.InstallationID != d.installation {
		return none, ErrDenied
	}
	started := time.Now().UTC()
	ctx, stop := context.WithDeadline(ctx, started.Add(DatabaseProviderProbeLifetime))
	defer stop()
	validUntil, err := confirmScopeDirectory(ctx, scope, confirm)
	if err != nil {
		return none, err
	}
	ctx, stopLease := context.WithDeadline(ctx, validUntil)
	defer stopLease()
	initial, err := d.lookup(ctx, scope)
	if err != nil {
		return none, err
	}
	closing, err := confirmScopeDirectory(ctx, scope, confirm)
	if err != nil {
		return none, err
	}
	ctx, stopClosing := context.WithDeadline(ctx, closing)
	defer stopClosing()
	current, err := d.lookup(ctx, scope)
	if err != nil || current != initial || ctx.Err() != nil {
		return none, ErrUnavailable
	}
	if current.generation == "" {
		return none, ErrNotFound
	}
	deadline, _ := ctx.Deadline()
	if !time.Now().Before(deadline) {
		return none, ErrUnavailable
	}
	return ScopeEnrollmentObservation{
		Scope: scope, OpenBaoGeneration: current.generation, WALGeneration: current.approval.Generation,
		ObservedAt: started, ValidUntil: deadline.UTC(),
	}, nil
}

type scopeEnrollmentSnapshot struct {
	generation string
	approval   store.WALApproval
}

func (d *ScopeEnrollmentDirectory) lookup(ctx context.Context, scope Scope) (scopeEnrollmentSnapshot, error) {
	var snapshot scopeEnrollmentSnapshot
	err := store.WithWALApproval(ctx, d.pool, d.wal, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx, approval store.WALApproval) (bool, error) {
		var err error
		snapshot.generation, err = readScopeEnrollmentGeneration(ctx, tx, scope)
		snapshot.approval = approval
		return err == nil, err
	})
	if err != nil {
		return scopeEnrollmentSnapshot{}, ErrUnavailable
	}
	return snapshot, nil
}

// LockCurrentPair keeps the exact live native pair stable through the
// caller's witness transaction. It uses the same shared lifecycle lock as
// Resolve and must run within the central API's read-committed SQL session.
func (d *ScopeEnrollmentDirectory) LockCurrentPair(ctx context.Context, tx pgx.Tx, scope Scope, generation string) error {
	if ctx == nil || tx == nil || scope.InstallationID != d.installation || !scope.valid() || !jwsv1.ValidJTI(generation) {
		return ErrDenied
	}
	const query = `SELECT iori_db_order.lock_scope_enrollment_witness_pair($1,$2,$3,$4,$5,$6)`
	var exact bool
	if err := tx.QueryRow(ctx, query, append(scopeArgs(scope), generation)...).Scan(&exact); err != nil || !exact {
		return ErrUnavailable
	}
	return nil
}

func (d *ScopeEnrollmentDirectory) CheckWitnessRuntime(ctx context.Context) error {
	const query = `SELECT current_user = session_user AND session_user = 'iori_api'
		AND pg_catalog.has_function_privilege(pg_catalog.to_regprocedure(
			'iori_db_order.lock_scope_enrollment_witness_pair(text,text,text,text,text,uuid)'), 'EXECUTE')`
	var ready bool
	if err := d.pool.QueryRow(ctx, query).Scan(&ready); err != nil || !ready {
		return ErrUnavailable
	}
	return nil
}

func readScopeEnrollmentGeneration(ctx context.Context, tx pgx.Tx, scope Scope) (string, error) {
	const query = `SELECT outcome, COALESCE(openbao_enrollment_generation::text, '')
		FROM iori_db_order.lookup_scope_directory_enrollment($1,$2,$3,$4,$5)`
	var outcome, generation string
	err := tx.QueryRow(ctx, query, scopeArgs(scope)...).Scan(&outcome, &generation)
	if err != nil || !((outcome == "ok" && jwsv1.ValidJTI(generation)) || (outcome == "not_found" && generation == "")) {
		return "", ErrUnavailable
	}
	return generation, nil
}
