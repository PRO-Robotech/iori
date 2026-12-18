// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// SpendRequestQuota charges the authenticated subject's canonical scope in its
// own WAL-confirmed transaction. A controller discovery read uses its Account. A positive duration is a
// confirmed rate denial. An error makes the decision unavailable, even if the
// charge has already committed.
func (s *Store) SpendRequestQuota(ctx context.Context, subject string, address Address, mutation, controller bool) (time.Duration, error) {
	ctx = withWALOperation(ctx, "request_quota")
	const query = `SELECT iori.spend_request_quota($1, $2, $3, $4, $5, $6::text::numeric)`
	var retryMicroseconds int64
	err := withWALApproval(ctx, s.requestPool(ctx), s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, approval WALApproval) (bool, error) {
		err := tx.QueryRow(ctx, query, address.AccountID, address.ProjectID, subject, mutation, controller,
			strconv.FormatUint(approval.Generation, 10)).Scan(&retryMicroseconds)
		return true, err
	}, walConfirmation{flushLocal: true})
	if err != nil {
		return 0, fmt.Errorf("spend PostgreSQL request quota: %w", err)
	}
	return time.Duration(retryMicroseconds) * time.Microsecond, nil
}
