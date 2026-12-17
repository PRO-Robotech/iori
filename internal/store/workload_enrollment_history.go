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
	return s.listWorkloadEnrollmentHistory(ctx, installation, nil, afterClientID, limit)
}

// ListApplicationWorkloadEnrollmentHistory reads all generations of one
// application, including retired keys. Use application RLS and the same
// historical placement predicate as installation_workload_enrollment_history.
// An empty application must never fall back to an installation-wide read.
func (s *Store) ListApplicationWorkloadEnrollmentHistory(ctx context.Context, installation WorkloadEnrollmentInstallation,
	application Address, afterClientID string, limit int,
) ([]WorkloadEnrollmentHistoryEntry, error) {
	if !validControllerApplication(application) {
		return nil, ErrWorkloadEnrollmentInvalid
	}
	return s.listWorkloadEnrollmentHistory(ctx, installation, &application, afterClientID, limit)
}

func (s *Store) listWorkloadEnrollmentHistory(ctx context.Context, installation WorkloadEnrollmentInstallation,
	application *Address, afterClientID string, limit int,
) ([]WorkloadEnrollmentHistoryEntry, error) {
	if !ids.IsValid(installation.ControllerHomeAccountID, "acc") || !ids.IsValid(installation.ControllerSubjectID, "sva") ||
		!jwsv1.ValidID(installation.TargetID) || !jwsv1.ValidID(installation.ClusterID) ||
		len(installation.Audience) > 512 || !workloaddelivery.ValidSubjectTokenAudience(installation.Audience) ||
		(afterClientID != "" && !ids.IsValid(afterClientID, "soc")) || limit < 1 || limit > MaxWorkloadEnrollmentHistoryPage {
		return nil, ErrWorkloadEnrollmentInvalid
	}
	const installationQuery = `SELECT account_id, project_id, application_id, service_account_id, client_id, generation, expires_at
		FROM iori.installation_workload_enrollment_history($1, $2, $3, $4, $5, $6)
		ORDER BY client_id COLLATE pg_catalog."C"`
	const applicationQuery = `SELECT e.account_id, e.project_id, e.application_id, b.service_account_id,
			e.client_id, e.generation, e.expires_at
		FROM iori.workload_enrollments AS e
		JOIN iori.workload_enrollment_subjects AS b USING (account_id, project_id, application_id)
		WHERE (e.account_id, e.project_id, e.application_id) = ($7, $8, $9)
		  AND e.cluster_id = $3 AND e.audience = $4 AND e.client_id COLLATE pg_catalog."C" > $5
		  AND EXISTS (
			SELECT FROM iori.assignment_generations AS g
			WHERE (g.account_id, g.project_id, g.application_id) = ($7, $8, $9)
			  AND g.controller_subject_id = $1
			  AND (g.controller_home_account_id = $10 OR (g.controller_home_account_id = '' AND g.account_id = $10))
			  AND g.targets @> pg_catalog.jsonb_build_array(
				pg_catalog.jsonb_build_object('kind', 'workloads', 'targetId', $2::text))
		  )
		ORDER BY e.client_id COLLATE pg_catalog."C"
		LIMIT $6`
	var page []WorkloadEnrollmentHistoryEntry
	scope := Address{AccountID: installation.ControllerHomeAccountID}
	query := installationQuery
	args := []any{installation.ControllerSubjectID, installation.TargetID, installation.ClusterID,
		installation.Audience, afterClientID, limit}
	if application != nil {
		scope = *application
		query = applicationQuery
		args = append(args, scope.AccountID, scope.ProjectID, scope.ApplicationID, installation.ControllerHomeAccountID)
	}
	err := s.protected(ctx, scope, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		rows, err := tx.Query(ctx, query, args...)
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
				!registrationversion.Valid(entry.ExpiresAt) || (application != nil && entry.Address != *application) {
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
