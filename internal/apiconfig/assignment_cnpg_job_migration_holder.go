// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

type nativeCNPGMigrationHolderConfig struct {
	PublicCAFile string `json:"publicCaFile"`
	CADERSHA256  string `json:"caDerSha256"`
	RecipientUID string `json:"recipientUid"`
}

type assignmentCNPGMigrationHolder struct {
	uid        string
	projection *cnpgKindMigrationProjection
	ca         []byte
	pin        string
}

func (h *assignmentCNPGMigrationHolder) execute(ctx context.Context, intent kindidentity.JobMigrationBrokerIntent) (
	kindidentity.JobMigrationBrokerResult, error,
) {
	client, pin, err := h.projection.open(ctx, kindidentity.JobMigrationBrokerIntentPath, kindidentity.JobMigrationBrokerPacketLimit)
	if err != nil {
		return kindidentity.JobMigrationBrokerResult{}, err
	}
	result, err := kindidentity.AwaitJobMigrationBrokerResult(ctx, client, intent)
	if err != nil && !errors.Is(err, dborderowner.ErrDenied) {
		return kindidentity.JobMigrationBrokerResult{}, err
	}
	if pinErr := h.projection.confirm(ctx, pin); pinErr != nil {
		return kindidentity.JobMigrationBrokerResult{}, pinErr
	}
	return result, err
}

func (h *assignmentCNPGMigrationHolder) issue(handoff workloadfederation.JobMigrationHandoff) dbordereffect.CNPGMigrationHolderExecution {
	return dbordereffect.CNPGMigrationHolderExecution{
		ServerCA: h.ca, ServerCASHA256: h.pin, Drain: h.drain,
		Issue: func(ctx context.Context, record dbordereffect.CNPGMigrationLeaseRecord, permit dbordereffect.CNPGMigrationApprovalReceipt,
			pod dbordereffect.CNPGMigrationPod,
		) (dbordereffect.CNPGMigrationSQLIdentity, error) {
			var empty dbordereffect.CNPGMigrationSQLIdentity
			if !record.Valid() || handoff.Witness.Pod.PodName != pod.Name || handoff.Witness.Pod.PodUID != pod.UID {
				return empty, dborderowner.ErrDenied
			}
			// A replay after acknowledgement recovers the original work row.
			// That older phase cannot dispatch again.
			reserved := record
			if reserved.Phase == dbordereffect.CNPGMigrationIssued {
				reserved.Version--
				reserved.Phase, reserved.LoginOID = dbordereffect.CNPGMigrationReserved, 0
			}
			prepared := handoff
			prepared.ValidUntil = record.Request.ExpiresAt
			prepared.Prepare.RecordedAt = prepared.Prepare.RecordedAt.UTC()
			result, err := h.execute(ctx, kindidentity.JobMigrationBrokerIntent{
				Version: 1, Operation: kindidentity.JobMigrationBrokerIssue, RecipientUID: h.uid, Lease: reserved, Handoff: &prepared, Permit: &permit,
			})
			if err != nil {
				return empty, err
			}
			if result.SQL == nil || !result.SQL.ConfirmedLease(record) {
				return empty, dborderowner.ErrDenied
			}
			return *result.SQL, nil
		},
	}
}

func (h *assignmentCNPGMigrationHolder) drain(ctx context.Context, record dbordereffect.CNPGMigrationLeaseRecord) error {
	result, err := h.execute(ctx, kindidentity.JobMigrationBrokerIntent{
		Version: 1, Operation: kindidentity.JobMigrationBrokerDrain, RecipientUID: h.uid, Lease: record,
	})
	if err != nil {
		return err
	}
	if result.Outcome != kindidentity.JobMigrationBrokerDrained {
		return dborderowner.ErrUnavailable
	}
	return nil
}
