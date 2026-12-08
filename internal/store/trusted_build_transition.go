// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"
)

type TrustedBuildState struct {
	Policy            TrustedBuildPolicy
	Generation        int64
	Digest            string
	RequiredPlatforms []string
	TransitionOpen    bool
	Mode              string
}

func (s TrustedBuildState) Equal(other TrustedBuildState) bool {
	return s.Policy == other.Policy && s.Generation == other.Generation && s.Digest == other.Digest &&
		s.TransitionOpen == other.TransitionOpen && s.Mode == other.Mode &&
		slices.Equal(s.RequiredPlatforms, other.RequiredPlatforms)
}

func readTrustedBuildState(ctx context.Context, tx pgx.Tx, address Address) (TrustedBuildState, error) {
	const query = `SELECT e.trusted_build_policy_id, e.trusted_build_policy_revision, e.trusted_build_generation,
		e.trusted_build_policy_digest, e.required_platforms,
		EXISTS (SELECT FROM iori.trusted_build_transitions AS t
			WHERE (t.account_id, t.project_id, t.application_id, t.environment_id) = ($1, $2, $3, $4)
				AND t.activated_at IS NULL),
		EXISTS (SELECT FROM iori.trusted_build_transitions AS t
			WHERE (t.account_id, t.project_id, t.application_id, t.environment_id) = ($1, $2, $3, $4)
				AND t.expected_policy_generation = e.trusted_build_generation - 1 AND t.activated_at IS NOT NULL)
		FROM iori.environments AS e
		WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) = ($1, $2, $3, $4)`
	var state TrustedBuildState
	var qualified bool
	err := tx.QueryRow(ctx, query, address.args()...).Scan(&state.Policy.ID, &state.Policy.Revision, &state.Generation,
		&state.Digest, &state.RequiredPlatforms, &state.TransitionOpen, &qualified)
	if err != nil {
		return TrustedBuildState{}, fmt.Errorf("read Environment trusted-build state: %w", err)
	}
	switch {
	case state.TransitionOpen:
		state.Mode = "closed"
	case state.Policy == (TrustedBuildPolicy{}) && (state.Generation == 0 || qualified):
		state.Mode = "base"
	case qualified && state.Digest != "":
		state.Mode = "trusted"
	default:
		// Migrated policy rows have no recorded owner fence.
		state.Mode = "closed"
	}
	return state, nil
}
