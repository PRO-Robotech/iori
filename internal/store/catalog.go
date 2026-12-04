// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/jackc/pgx/v5"
)

// CatalogBatchSize bounds the candidates held for one authorization window.
const CatalogBatchSize = 16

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
	return s.protected(ctx, project, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		rows, err := tx.Query(ctx, query, project.AccountID, project.ProjectID, q.Name, createdAt, id, q.Limit)
		if err != nil {
			return false, fmt.Errorf("query project applications: %w", err)
		}
		return true, scanCatalogBatches(rows, scanApplication, visit)
	})
}

// ScanEnvironments visits canonical Application candidates and rechecks its local
// confirmation in the same snapshot. A withdrawn parent is distinct from an empty list.
func (s *Store) ScanEnvironments(ctx context.Context, app Address, q CatalogQuery, visit func([]Environment) (bool, error)) error {
	const parent = `SELECT confirmed FROM iori.applications
		WHERE (account_id, project_id, application_id) = ($1, $2, $3)`
	const query = `SELECT account_id, project_id, application_id, environment_id, name, created_at, confirmed,
		required_platforms, creator_id, creator_kind, creator_client_id,
		trusted_build_policy_id, trusted_build_policy_revision, trusted_build_generation
		FROM iori.environments
		WHERE (account_id, project_id, application_id) = ($1, $2, $3)
		AND ($4::text = '' OR name = $4)
		AND ($5::timestamptz IS NULL OR (created_at, environment_id COLLATE "C") > ($5, $6::text COLLATE "C"))
		ORDER BY created_at, environment_id COLLATE "C" LIMIT $7`
	createdAt, id := q.position()
	return s.protected(ctx, app, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var confirmed bool
		err := tx.QueryRow(ctx, parent, app.AccountID, app.ProjectID, app.ApplicationID).Scan(&confirmed)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !confirmed) {
			return false, ErrNotFound
		}
		if err != nil {
			return false, fmt.Errorf("check local application parent: %w", err)
		}
		rows, err := tx.Query(ctx, query, app.AccountID, app.ProjectID, app.ApplicationID, q.Name, createdAt, id, q.Limit)
		if err != nil {
			return false, fmt.Errorf("query application environments: %w", err)
		}
		return true, scanCatalogBatches(rows, scanEnvironment, visit)
	})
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

func scanCatalogRows[T any](rows pgx.Rows, scan func(pgx.Row) (T, error), visit func(T) (bool, error)) error {
	defer rows.Close()
	for rows.Next() {
		candidate, err := scan(rows)
		if err != nil {
			return err
		}
		stop, err := visit(candidate)
		if err != nil || stop {
			return err
		}
	}
	return rows.Err()
}

func scanCatalogBatches[T any](rows pgx.Rows, scan func(pgx.Row) (T, error), visit func([]T) (bool, error)) error {
	batch := make([]T, 0, CatalogBatchSize)
	err := scanCatalogRows(rows, scan, func(candidate T) (bool, error) {
		batch = append(batch, candidate)
		if len(batch) < CatalogBatchSize {
			return false, nil
		}
		stop, err := visit(batch)
		batch = batch[:0]
		return stop, err
	})
	if err != nil || len(batch) == 0 {
		return err
	}
	_, err = visit(batch)
	return err
}
