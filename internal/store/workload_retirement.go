// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"fmt"
	"regexp"

	"github.com/jackc/pgx/v5"
)

const MaxWorkloadRetirements = 128

var workloadComponentID = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// WorkloadRetirement identifies a removal from one exact immutable revision.
// Reusing ComponentID can create another episode while this one is unresolved.
type WorkloadRetirement struct {
	ComponentID, ComponentKind string
	RemovedAtRevision          int64
}

// ValidWorkloadRetirements verifies the oldest bounded batch and its canonical order.
func ValidWorkloadRetirements(items []WorkloadRetirement, more bool, desiredRevision int64) bool {
	if len(items) > MaxWorkloadRetirements || (more && len(items) != MaxWorkloadRetirements) {
		return false
	}
	var previous WorkloadRetirement
	for _, item := range items {
		if !workloadComponentID.MatchString(item.ComponentID) || (item.ComponentKind != "web" && item.ComponentKind != "worker") ||
			item.RemovedAtRevision <= 1 || item.RemovedAtRevision > desiredRevision || item.RemovedAtRevision < previous.RemovedAtRevision ||
			(item.RemovedAtRevision == previous.RemovedAtRevision && item.ComponentID <= previous.ComponentID) {
			return false
		}
		previous = item
	}
	return true
}

func readWorkloadRetirements(ctx context.Context, tx pgx.Tx, address Address) ([]WorkloadRetirement, bool, error) {
	const query = `SELECT component_id, component_kind, removed_at_revision
		FROM iori.workload_retirements
		WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)
			AND settled_at_revision IS NULL
		ORDER BY removed_at_revision, component_id LIMIT $5`
	rows, err := tx.Query(ctx, query, append(address.args(), MaxWorkloadRetirements+1)...)
	if err != nil {
		return nil, false, fmt.Errorf("query workload retirements: %w", err)
	}
	retirements, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (WorkloadRetirement, error) {
		var retirement WorkloadRetirement
		err := row.Scan(&retirement.ComponentID, &retirement.ComponentKind, &retirement.RemovedAtRevision)
		return retirement, err
	})
	if err != nil {
		return nil, false, fmt.Errorf("read workload retirements: %w", err)
	}
	if len(retirements) > MaxWorkloadRetirements {
		return retirements[:MaxWorkloadRetirements], true, nil
	}
	return retirements, false, nil
}
