// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/workloadusage/contract"
)

type WorkloadUsageHistory struct {
	Previous                       *StatusObservation
	PreviousCohorts, LatestCohorts []contract.Cohort
}

func (s *Store) ReadWorkloadUsageStatus(ctx context.Context, address Address, evaluatedAt time.Time) (RevisionStatusState, error) {
	return s.readRevisionStatus(ctx, address, 0, evaluatedAt, true)
}

func writeWorkloadUsage(ctx context.Context, tx pgx.Tx, request *StatusRequest) error {
	const insert = `INSERT INTO iori.status_usage_observations
		(account_id, project_id, application_id, environment_id, generation, sequence, revision, operation_id, cohorts)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`
	_, err := tx.Exec(ctx, insert, append(request.Receipt.Address.args(),
		request.Generation, request.Sequence, request.Revision, request.Receipt.ID, request.UsageCohorts)...)
	if err != nil {
		return fmt.Errorf("retain verified workload usage cohort: %w", err)
	}
	return nil
}

func readWorkloadUsageHistory(ctx context.Context, tx pgx.Tx, address Address, last *StatusObservation) (*WorkloadUsageHistory, error) {
	// Do not skip an intervening report that lacks an ownership proof.
	const prior = ` AND o.generation = $5 AND o.sequence < $6 ORDER BY o.sequence DESC LIMIT 1`
	previous, err := readStatusObservation(ctx, tx, prior, append(address.args(), last.Generation, last.Sequence)...)
	if err != nil || previous == nil {
		return nil, err
	}
	const query = `SELECT sequence, cohorts FROM iori.status_usage_observations
		WHERE (account_id, project_id, application_id, environment_id, generation) = ($1,$2,$3,$4,$5)
		AND sequence IN ($6, $7)`
	rows, err := tx.Query(ctx, query, append(address.args(), last.Generation, previous.Sequence, last.Sequence)...)
	if err != nil {
		return nil, fmt.Errorf("read verified workload usage cohorts: %w", err)
	}
	defer rows.Close()
	result := &WorkloadUsageHistory{Previous: previous}
	for rows.Next() {
		var sequence int64
		var cohorts []contract.Cohort
		if err := rows.Scan(&sequence, &cohorts); err != nil {
			return nil, fmt.Errorf("decode verified workload usage cohort: %w", err)
		}
		if sequence == last.Sequence {
			result.LatestCohorts = cohorts
		} else {
			result.PreviousCohorts = cohorts
		}
	}
	return result, rows.Err()
}
