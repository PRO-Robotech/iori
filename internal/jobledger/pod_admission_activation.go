// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// CheckPodAdmissionActivation confirms that the installed namespace coverage
// is active and durable before the owner starts serving registration requests.
func (s *Postgres) CheckPodAdmissionActivation(ctx context.Context, scope Scope, slot Slot, activationID, profileDigest string) error {
	if !scope.valid() || !slot.valid() || slot.Namespace != scope.Address.AccountID ||
		!jwsv1.ValidJTI(activationID) || !digestPattern.MatchString(profileDigest) {
		return ErrInvalid
	}
	if !s.podAdmissionVerified {
		return ErrUnavailable
	}
	return s.transaction(ctx, pgx.ReadOnly, func(tx pgx.Tx) error {
		const query = `SELECT true FROM iori_job_ledger.pod_admission_activations
			WHERE activation_id = $1::text::uuid AND installation_id = $2 AND cluster_id = $3
			  AND object_namespace = $4 AND namespace_uid = $5 AND profile_digest = $6 AND retired_at IS NULL`
		var active bool
		err := tx.QueryRow(ctx, query, activationID, scope.InstallationID, slot.ClusterID, slot.Namespace, slot.NamespaceUID, profileDigest).Scan(&active)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDenied
		}
		return err
	})
}
