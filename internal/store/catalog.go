// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/jackc/pgx/v5"
)

// CatalogBatchSize bounds the candidates held for one authorization window.
const CatalogBatchSize = 16

// CatalogCandidateLimit is the number of candidates allowed per attempt.
// The SQL limit allows one additional row to detect an incomplete scan.
const CatalogCandidateLimit = 500

const maxConcurrentCatalogSnapshots = 3

// ErrCatalogDeadline means the catalog budget expired outside PostgreSQL.
var ErrCatalogDeadline = errors.New("catalog attempt expired")

// CatalogQuery restricts a scan to the requested name and keyset position.
type CatalogQuery struct {
	Name  string
	After *pagetoken.Cursor
	Limit int
}

func (q CatalogQuery) position() (*time.Time, string) {
	if q.After == nil {
		return nil, ""
	}
	return &q.After.CreatedAt, q.After.ID
}

// ReadApplication reads exact metadata under the canonical scope and WAL boundary.
func (s *Store) ReadApplication(ctx context.Context, address Address) (Application, error) {
	const query = `SELECT account_id, project_id, application_id, name, created_at, confirmed,
		creator_id, creator_kind, creator_client_id FROM iori.applications
		WHERE (account_id, project_id, application_id) = ($1, $2, $3)`
	var app Application
	err := s.protected(ctx, address, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		app, err = scanApplication(tx.QueryRow(ctx, query, address.AccountID, address.ProjectID, address.ApplicationID))
		if errors.Is(err, pgx.ErrNoRows) {
			return false, ErrNotFound
		}
		return true, err
	})
	if err != nil {
		return Application{}, err
	}
	return app, nil
}

// ScanApplications visits ordered batches of canonical Project candidates
// before confirming the WAL boundary of a single snapshot.
func (s *Store) ScanApplications(ctx context.Context, project Address, q CatalogQuery, visit func([]Application) (bool, error)) error {
	const query = `SELECT account_id, project_id, application_id, name, created_at, confirmed,
		creator_id, creator_kind, creator_client_id FROM iori.applications
		WHERE (account_id, project_id) = ($1, $2)
		AND ($3::text = '' OR name = $3)
		AND ($4::timestamptz IS NULL OR (created_at, application_id COLLATE "C") > ($4, $5::text COLLATE "C"))
		ORDER BY created_at, application_id COLLATE "C" LIMIT $6`
	createdAt, id := q.position()
	return visitCatalogSnapshot(ctx, s, project, q, func(tx pgx.Tx) (pgx.Rows, error) {
		rows, err := tx.Query(ctx, query, project.AccountID, project.ProjectID, q.Name, createdAt, id, q.Limit)
		if err != nil {
			return nil, fmt.Errorf("query project applications: %w", err)
		}
		return rows, nil
	}, scanApplication, visit)
}

// ScanEnvironments visits canonical Application candidates and rechecks its local
// confirmation in the same snapshot. A withdrawn parent is distinct from an empty list.
func (s *Store) ScanEnvironments(ctx context.Context, app Address, q CatalogQuery, visit func([]Environment) (bool, error)) error {
	const parent = `SELECT confirmed FROM iori.applications
		WHERE (account_id, project_id, application_id) = ($1, $2, $3)`
	const query = `SELECT account_id, project_id, application_id, environment_id, name, created_at, confirmed,
		required_platforms, creator_id, creator_kind, creator_client_id,
		trusted_build_policy_id, trusted_build_policy_revision, trusted_build_generation, trusted_build_policy_digest,
		` + environmentConfirmationVersion + `
		FROM iori.environments AS e
		WHERE (account_id, project_id, application_id) = ($1, $2, $3)
		AND ($4::text = '' OR name = $4)
		AND ($5::timestamptz IS NULL OR (created_at, environment_id COLLATE "C") > ($5, $6::text COLLATE "C"))
		ORDER BY created_at, environment_id COLLATE "C" LIMIT $7`
	createdAt, id := q.position()
	return visitCatalogSnapshot(ctx, s, app, q, func(tx pgx.Tx) (pgx.Rows, error) {
		var confirmed bool
		err := tx.QueryRow(ctx, parent, app.AccountID, app.ProjectID, app.ApplicationID).Scan(&confirmed)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !confirmed) {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, fmt.Errorf("check local application parent: %w", err)
		}
		rows, err := tx.Query(ctx, query, app.AccountID, app.ProjectID, app.ApplicationID, q.Name, createdAt, id, q.Limit)
		if err != nil {
			return nil, fmt.Errorf("query application environments: %w", err)
		}
		return rows, nil
	}, scanEnvironment, visit)
}

func scanApplication(row pgx.Row) (Application, error) {
	var app Application
	var creator creatorColumns
	err := row.Scan(&app.Address.AccountID, &app.Address.ProjectID, &app.Address.ApplicationID, &app.Name,
		&app.CreatedAt, &app.Confirmed, &creator.id, &creator.kind, &creator.clientID)
	if err != nil {
		return Application{}, err
	}
	app.CreatedAt = app.CreatedAt.UTC()
	app.Creator = creator.value()
	return app, nil
}

// visitCatalogSnapshot makes all batches from one protected snapshot available
// without keeping a database session open during external authorization.
func visitCatalogSnapshot[T any](ctx context.Context, s *Store, address Address, q CatalogQuery,
	query func(pgx.Tx) (pgx.Rows, error), scan func(pgx.Row) (T, error), visit func([]T) (bool, error)) error {
	if q.Limit < 0 || q.Limit > CatalogCandidateLimit+1 {
		return errors.New("invalid catalog snapshot limit")
	}
	ctx = withWALOperation(ctx, "catalog_snapshot")
	// Retain the authorization bound of the heavy SQL pool independently
	// of its connection lifetime.
	select {
	case s.catalogSlots <- struct{}{}:
		defer func() { <-s.catalogSlots }()
	case <-ctx.Done():
		return ErrCatalogDeadline
	}
	var snapshot []T
	return withWALApproval(ctx, s.requestPool(ctx), s.authority, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx, _ WALApproval) (bool, error) {
		if err := scopeTransaction(ctx, tx, address); err != nil {
			return false, err
		}
		rows, err := query(tx)
		if err != nil {
			return false, err
		}
		snapshot, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (T, error) {
			return scan(row)
		})
		return err == nil, err
	}, walConfirmation{flushLocal: true, checkSnapshot: func() error {
		for batch := range slices.Chunk(snapshot, CatalogBatchSize) {
			if ctx.Err() != nil {
				return ErrCatalogDeadline
			}
			stop, err := visit(batch)
			if err != nil || stop {
				return err
			}
		}
		if ctx.Err() != nil {
			return ErrCatalogDeadline
		}
		return nil
	}})
}
