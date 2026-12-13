// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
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
	Transition        *TrustedBuildTransition
	Activation        *TrustedBuildActivation
}

// TrustedBuildActivation exposes the durable receipt and its proof pin without
// granting reads of the original signed evidence.
type TrustedBuildActivation struct {
	OperationID, BundleDigest string
	ExpiresEpoch              int64
}

// TrustedBuildTransition identifies the immutable policy change bound to an assignment.
type TrustedBuildTransition struct {
	PreviousPolicy, NextPolicy                                TrustedBuildPolicyEpoch
	PreviousAssignmentGeneration, SuccessorGeneration         int64
	Revision                                                  int64
	TargetsDigest, ControllerSubjectID, AssignmentOperationID string
}

type TrustedBuildPolicyEpoch struct {
	Policy     TrustedBuildPolicy
	Generation int64
	Digest     string
}

func (s TrustedBuildState) Equal(other TrustedBuildState) bool {
	sameTransition := s.Transition == other.Transition ||
		(s.Transition != nil && other.Transition != nil && *s.Transition == *other.Transition)
	sameActivation := s.Activation == other.Activation ||
		(s.Activation != nil && other.Activation != nil && *s.Activation == *other.Activation)
	return sameTransition && sameActivation && s.Policy == other.Policy && s.Generation == other.Generation && s.Digest == other.Digest &&
		s.TransitionOpen == other.TransitionOpen && s.Mode == other.Mode &&
		slices.Equal(s.RequiredPlatforms, other.RequiredPlatforms)
}

const trustedBuildStateQuery = `SELECT e.trusted_build_policy_id, e.trusted_build_policy_revision, e.trusted_build_generation,
		e.trusted_build_policy_digest, e.required_platforms,
		EXISTS (SELECT FROM iori.trusted_build_transitions AS t
			WHERE (t.account_id, t.project_id, t.application_id, t.environment_id) = ($1, $2, $3, $4)
				AND t.activated_at IS NULL),
		EXISTS (SELECT FROM iori.trusted_build_transitions AS t
			WHERE (t.account_id, t.project_id, t.application_id, t.environment_id) = ($1, $2, $3, $4)
				AND t.expected_policy_generation = e.trusted_build_generation - 1 AND t.activated_at IS NOT NULL)
		FROM iori.environments AS e
		WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) = ($1, $2, $3, $4)`

func readTrustedBuildState(ctx context.Context, tx pgx.Tx, address Address) (TrustedBuildState, error) {
	return scanTrustedBuildState(tx.QueryRow(ctx, trustedBuildStateQuery, address.args()...))
}

func scanTrustedBuildState(row pgx.Row) (TrustedBuildState, error) {
	var state TrustedBuildState
	var qualified bool
	err := row.Scan(&state.Policy.ID, &state.Policy.Revision, &state.Generation,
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

func readBoundTrustedBuildTransition(ctx context.Context, tx pgx.Tx, address Address, latest *AssignmentRecord,
	previousPolicyGeneration, revision int64, pending bool) (*TrustedBuildTransition, error) {
	const query = `SELECT expected_policy_id, expected_policy_revision, expected_policy_digest, expected_policy_generation,
		new_policy_id, new_policy_revision, new_policy_digest, expected_policy_generation + 1,
		expected_assignment_generation, successor_generation, expected_revision, targets_digest, expected_controller, assignment_operation_id
		FROM iori.trusted_build_transitions
		WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)
		AND expected_policy_generation = $5 AND successor_generation = $6
		  AND expected_revision = $7 AND (activated_at IS NULL) = $8`
	var transition TrustedBuildTransition
	err := tx.QueryRow(ctx, query, append(address.args(), previousPolicyGeneration, latest.Generation, revision, pending)...).
		Scan(&transition.PreviousPolicy.Policy.ID, &transition.PreviousPolicy.Policy.Revision,
			&transition.PreviousPolicy.Digest, &transition.PreviousPolicy.Generation,
			&transition.NextPolicy.Policy.ID, &transition.NextPolicy.Policy.Revision, &transition.NextPolicy.Digest, &transition.NextPolicy.Generation,
			&transition.PreviousAssignmentGeneration, &transition.SuccessorGeneration, &transition.Revision,
			&transition.TargetsDigest, &transition.ControllerSubjectID, &transition.AssignmentOperationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read bound trusted-build transition: %w", err)
	}
	if transition.TargetsDigest != latest.TargetsDigest || transition.ControllerSubjectID != latest.ControllerSubjectID ||
		pending != (latest.ActivatedAt == nil) {
		return nil, errors.New("trusted-build transition disagrees with the bound assignment")
	}
	return &transition, nil
}

func readTrustedBuildActivation(ctx context.Context, tx pgx.Tx, address Address, generation int64) (*TrustedBuildActivation, error) {
	const query = `SELECT operation_id, trusted_build_bundle_digest, trusted_build_expires_epoch
		FROM iori.assignment_activations
		WHERE (account_id, project_id, application_id, environment_id, generation) = ($1, $2, $3, $4, $5)
		AND trusted_build_bundle_digest IS NOT NULL`
	var activation TrustedBuildActivation
	if err := tx.QueryRow(ctx, query, append(address.args(), generation)...).
		Scan(&activation.OperationID, &activation.BundleDigest, &activation.ExpiresEpoch); err != nil {
		return nil, fmt.Errorf("read exact trusted-build activation proof pin: %w", err)
	}
	return &activation, nil
}
