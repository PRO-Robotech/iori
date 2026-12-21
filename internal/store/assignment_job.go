// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"fmt"
	"maps"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// InitialJobComponent returns the single Job eligible for Job-only placement
// in an accepted declaration. This placement cannot own deployments, routes
// or database orders.
func InitialJobComponent(saved *Snapshot) string {
	if saved == nil || saved.Revision <= 0 {
		return ""
	}
	return initialJobComponent(saved)
}

func initialJobComponent(snapshot *Snapshot) string {
	if snapshot.NormalizationVersion < spec.Version3 {
		return ""
	}
	var declaration ioriv1.ApplicationSpec
	if err := protojson.Unmarshal(snapshot.Spec, &declaration); err != nil ||
		len(declaration.Components) != 1 || declaration.Components[0].GetKind() != "job" || len(declaration.DatabaseRequests) != 0 {
		return ""
	}
	normalized, err := spec.NormalizeV1(&declaration, snapshot.NormalizationVersion)
	if err != nil || normalized.Digest != snapshot.Digest || !proto.Equal(normalized.Spec, &declaration) ||
		!maps.Equal(normalized.ComponentFingerprints, snapshot.ComponentFingerprints) {
		return ""
	}
	return declaration.Components[0].GetComponentId()
}

// checkInitialJobPlacement requires the caller to hold the Environment lock
// shared with RequestAssignment. A cross-Account installation placement made
// while the Environment was empty owns workloads only. The installation's Job
// placement requires the first accepted declaration and no prior assignment.
func checkInitialJobPlacement(ctx context.Context, tx pgx.Tx, address Address) error {
	const query = `SELECT EXISTS (
		SELECT FROM iori.assignment_heads AS h
		JOIN iori.assignment_generations AS g USING (account_id, project_id, application_id, environment_id)
		WHERE (h.account_id, h.project_id, h.application_id, h.environment_id) = ($1, $2, $3, $4)
		AND g.generation = h.latest_generation AND g.initial_workload_placement AND g.controller_home_account_id <> ''
	)`
	var workloadPlacement bool
	if err := tx.QueryRow(ctx, query, address.args()...).Scan(&workloadPlacement); err != nil {
		return fmt.Errorf("check initial Job assignment: %w", err)
	}
	if workloadPlacement {
		return ErrAssignmentConflict
	}
	return nil
}
