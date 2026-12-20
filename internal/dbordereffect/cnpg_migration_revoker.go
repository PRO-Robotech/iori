// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

// CNPGMigrationRevoker resumes retirement from the durable journal without a
// live Job Prepare request or access to the human signing authority.
type CNPGMigrationRevoker struct {
	coordinator *CNPGMigrationCoordinator
}

func NewCNPGMigrationRevoker(readTLS ReadCNPGMigrationMachineTLS, journal CNPGMigrationLeaseJournal,
	stage *CNPGMigrationOpenBaoStage,
) (*CNPGMigrationRevoker, error) {
	if readTLS == nil || journal == nil || stage == nil || stage.client == nil {
		return nil, dborderowner.ErrInvalid
	}
	broker := &CNPGMigrationBroker{readTLS: readTLS, connect: pgx.ConnectConfig}
	return &CNPGMigrationRevoker{coordinator: &CNPGMigrationCoordinator{broker: broker, journal: journal, stage: stage}}, nil
}

func NewCNPGMigrationHolderRevoker(drain func(context.Context, CNPGMigrationLeaseRecord) error, journal CNPGMigrationLeaseJournal,
	stage *CNPGMigrationOpenBaoStage,
) (*CNPGMigrationRevoker, error) {
	if drain == nil || journal == nil || stage == nil || stage.client == nil {
		return nil, dborderowner.ErrInvalid
	}
	return &CNPGMigrationRevoker{coordinator: &CNPGMigrationCoordinator{journal: journal, stage: stage,
		holder: &CNPGMigrationHolderExecution{Drain: drain}}}, nil
}

func (r *CNPGMigrationRevoker) Revoke(ctx context.Context, request CNPGMigrationLeaseRequest) error {
	if r == nil || r.coordinator == nil {
		return dborderowner.ErrUnavailable
	}
	return r.coordinator.Revoke(ctx, request)
}

func (r *CNPGMigrationRevoker) Reconcile(ctx context.Context, limit int) error {
	if r == nil || r.coordinator == nil {
		return dborderowner.ErrUnavailable
	}
	return r.coordinator.ReconcileRevocations(ctx, limit)
}
