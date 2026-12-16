// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const MaxWorkloadEnrollmentHistoryPage = 128

// WorkloadEnrollmentInstallation is the trusted placement and Vault profile
// for an installation history read.
type WorkloadEnrollmentInstallation struct {
	ControllerHomeAccountID string
	ControllerSubjectID     string
	TargetID                string
	ClusterID               string
	Audience                string
}

// WorkloadEnrollmentHistoryEntry records one exact issued key. It supplies
// positive retirement candidates and says nothing about current eligibility.
type WorkloadEnrollmentHistoryEntry struct {
	Address          Address
	ServiceAccountID string
	ClientID         string
	Generation       int64
	ExpiresAt        time.Time
}

// ListInstallationWorkloadEnrollmentHistory returns one WAL-confirmed page in
// canonical ClientID order. afterClientID is an exclusive cursor. Expired keys,
// superseded keys, and keys of formerly assigned Applications remain visible.
// A caller must independently prove retirement before changing an ACL.
func (s *Store) ListInstallationWorkloadEnrollmentHistory(ctx context.Context, installation WorkloadEnrollmentInstallation,
	afterClientID string, limit int,
) ([]WorkloadEnrollmentHistoryEntry, error) {
	if !ids.IsValid(installation.ControllerHomeAccountID, "acc") || !ids.IsValid(installation.ControllerSubjectID, "sva") ||
		!jwsv1.ValidID(installation.TargetID) || !jwsv1.ValidID(installation.ClusterID) ||
		len(installation.Audience) > 512 || !workloaddelivery.ValidSubjectTokenAudience(installation.Audience) ||
		(afterClientID != "" && !ids.IsValid(afterClientID, "soc")) || limit < 1 || limit > MaxWorkloadEnrollmentHistoryPage {
		return nil, ErrWorkloadEnrollmentInvalid
	}
	const query = `SELECT account_id, project_id, application_id, service_account_id, client_id, generation, expires_at
		FROM iori.installation_workload_enrollment_history($1, $2, $3, $4, $5, $6)
		ORDER BY client_id COLLATE pg_catalog."C"`
	var page []WorkloadEnrollmentHistoryEntry
	scope := Address{AccountID: installation.ControllerHomeAccountID}
	err := s.protected(ctx, scope, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		rows, err := tx.Query(ctx, query, installation.ControllerSubjectID, installation.TargetID, installation.ClusterID,
			installation.Audience, afterClientID, limit)
		if err != nil {
			return false, fmt.Errorf("query installation workload enrollment history: %w", err)
		}
		lastClientID := afterClientID
		page, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (WorkloadEnrollmentHistoryEntry, error) {
			var entry WorkloadEnrollmentHistoryEntry
			if err := row.Scan(&entry.Address.AccountID, &entry.Address.ProjectID, &entry.Address.ApplicationID,
				&entry.ServiceAccountID, &entry.ClientID, &entry.Generation, &entry.ExpiresAt); err != nil {
				return WorkloadEnrollmentHistoryEntry{}, err
			}
			if !validWorkloadEnrollmentAddress(entry.Address, installation.ClusterID) || !ids.IsValid(entry.ServiceAccountID, "sva") ||
				!ids.IsValid(entry.ClientID, "soc") || entry.ClientID <= lastClientID || entry.Generation < 1 ||
				!registrationversion.Valid(entry.ExpiresAt) {
				return WorkloadEnrollmentHistoryEntry{}, errors.New("invalid installation workload enrollment history row")
			}
			lastClientID = entry.ClientID
			entry.ExpiresAt = entry.ExpiresAt.UTC()
			return entry, nil
		})
		if err != nil {
			return false, fmt.Errorf("read installation workload enrollment history: %w", err)
		}
		if len(page) > limit {
			return false, errors.New("installation workload enrollment history exceeds the page limit")
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return page, nil
}
