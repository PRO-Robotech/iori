// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

const MaxRouteRetirements = 128

// RouteRetirement is an open requirement to remove one exact route reference.
type RouteRetirement struct {
	RouteID, RouteVersion string
	RemovedAtRevision     int64
}

func readRouteRetirements(ctx context.Context, tx pgx.Tx, address Address) ([]RouteRetirement, error) {
	const query = `SELECT route_id, route_version, removed_at_revision
		FROM iori.route_retirements
		WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)
		AND restored_at_revision IS NULL AND settled_at_revision IS NULL
		ORDER BY route_id, route_version`
	rows, err := tx.Query(ctx, query, address.args()...)
	if err != nil {
		return nil, fmt.Errorf("query route retirements: %w", err)
	}
	retirements, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (RouteRetirement, error) {
		var retirement RouteRetirement
		err := row.Scan(&retirement.RouteID, &retirement.RouteVersion, &retirement.RemovedAtRevision)
		return retirement, err
	})
	if err != nil {
		return nil, fmt.Errorf("read route retirements: %w", err)
	}
	return retirements, nil
}
