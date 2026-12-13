// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

type SpecRevisionSummary struct {
	Revision  int64
	CreatedAt time.Time
	Digest    string
}

const committedSpecHead = `(SELECT revision FROM iori.spec_heads
	WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4))`

// ListSpecRevisions reads an exact Environment's append-only history. The first
// page is bounded by the snapshot's head. Each subsequent page is strictly
// below a returned revision, so newer appends cannot enter the traversal.
func (s *Store) ListSpecRevisions(ctx context.Context, address Address, before *int64, limit int) ([]SpecRevisionSummary, error) {
	const query = `SELECT revision, created_at, digest FROM iori.spec_revisions
		WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)
		AND revision <= ` + committedSpecHead + ` AND revision <= $5
		ORDER BY revision DESC LIMIT $6`
	maxRevision := int64(math.MaxInt64)
	if before != nil {
		maxRevision = *before - 1
	}
	var summaries []SpecRevisionSummary
	err := s.protected(ctx, address, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		if err := requireConfirmedReadEnvironment(ctx, tx, address); err != nil {
			return false, err
		}
		rows, err := tx.Query(ctx, query, append(address.args(), maxRevision, limit)...)
		if err != nil {
			return false, fmt.Errorf("query declaration history: %w", err)
		}
		summaries, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (SpecRevisionSummary, error) {
			var summary SpecRevisionSummary
			err := row.Scan(&summary.Revision, &summary.CreatedAt, &summary.Digest)
			return summary, err
		})
		if err != nil {
			return false, fmt.Errorf("read declaration history: %w", err)
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return summaries, nil
}

// ReadSpecRevision returns an exact saved declaration. A nil snapshot with no
// error represents a missing revision of an already confirmed Environment.
func (s *Store) ReadSpecRevision(ctx context.Context, address Address, revision int64) (*Snapshot, error) {
	var snapshot *Snapshot
	err := s.protected(ctx, address, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		if err := requireConfirmedReadEnvironment(ctx, tx, address); err != nil {
			return false, err
		}
		var err error
		snapshot, err = readSpecRevision(ctx, tx, address, revision)
		return true, err
	})
	if err != nil {
		return nil, err
	}
	return snapshot, nil
}

func readSpecRevision(ctx context.Context, tx pgx.Tx, address Address, revision int64) (*Snapshot, error) {
	const query = `SELECT revision, normalization_version, created_at, digest, spec, component_fingerprints
		FROM iori.spec_revisions
		WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)
		AND revision = $5 AND revision <= ` + committedSpecHead
	var saved Snapshot
	err := tx.QueryRow(ctx, query, append(address.args(), revision)...).Scan(&saved.Revision, &saved.NormalizationVersion,
		&saved.CreatedAt, &saved.Digest, &saved.Spec, &saved.ComponentFingerprints)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read declaration revision: %w", err)
	}
	saved.CreatedAt = saved.CreatedAt.UTC()
	return &saved, nil
}

const confirmedReadEnvironmentSource = `
	FROM iori.environments AS e JOIN iori.applications AS a USING (account_id, project_id, application_id)
	WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) = ($1, $2, $3, $4)`

const readEnvironmentConfirmationQuery = `SELECT e.confirmed AND a.confirmed` + confirmedReadEnvironmentSource
const confirmedReadEnvironmentPredicate = ` AND EXISTS (SELECT 1` + confirmedReadEnvironmentSource + ` AND e.confirmed AND a.confirmed)`

func requireConfirmedReadEnvironment(ctx context.Context, tx pgx.Tx, address Address) error {
	return scanConfirmedReadEnvironment(tx.QueryRow(ctx, readEnvironmentConfirmationQuery, address.args()...))
}

func scanConfirmedReadEnvironment(row pgx.Row) error {
	var confirmed bool
	err := row.Scan(&confirmed)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !confirmed) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("check confirmed environment: %w", err)
	}
	return nil
}
