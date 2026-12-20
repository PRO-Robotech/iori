// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

// ConfirmOpenBaoEnrollmentGeneration reads the UUID stored by allocation.
// It checks the exact enrollment and the expected WAL approval under the
// same read-only lifecycle lock used by ConfirmEnrolled.
func (r *ScopeRegistrar) ConfirmOpenBaoEnrollmentGeneration(ctx context.Context, enrollment ScopeEnrollment,
	proof []byte, expected store.WALApproval,
) (string, error) {
	if r == nil || r.registry == nil || ctx == nil || expected.Generation == 0 || expected.Standby == "" {
		return "", ErrInvalid
	}
	var generation string
	_, err := r.confirmEnrolled(ctx, enrollment, proof, func(ctx context.Context, tx pgx.Tx, approval store.WALApproval) error {
		if approval != expected {
			return ErrUnavailable
		}
		const query = `SELECT iori_db_order.confirm_scope_provider_openbao_generation($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)::text`
		var value *string
		if err := tx.QueryRow(ctx, query, scopeProviderPairArgs(enrollment)...).Scan(&value); err != nil {
			return ErrUnavailable
		}
		if value == nil || !jwsv1.ValidJTI(*value) {
			return ErrDenied
		}
		generation = *value
		return nil
	})
	if err != nil {
		return "", err
	}
	return generation, nil
}
