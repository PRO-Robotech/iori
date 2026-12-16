// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// MaxVaultProjectionEnvironmentPage bounds the local work in a Project page.
const MaxVaultProjectionEnvironmentPage = 32

var ErrVaultProjectionEnvironmentCursor = errors.New("invalid Vault projection environment page cursor or limit")

// VaultProjectionProjectEpoch identifies the complete local roster and the WAL
// approval under which it was read.
type VaultProjectionProjectEpoch struct {
	WALGeneration uint64
	Count         int64
	Digest        string
}

// VaultProjectionEnvironment identifies locally confirmed reservations for
// which the reconciler must still obtain live Kaname registration evidence.
type VaultProjectionEnvironment struct {
	ApplicationID, EnvironmentID           string
	ApplicationVersion, EnvironmentVersion time.Time
}

type VaultProjectionEnvironmentCursor struct {
	ApplicationID string
	EnvironmentID string
}

type VaultProjectionEnvironmentPage struct {
	WALGeneration uint64
	Environments  []VaultProjectionEnvironment
	Next          *VaultProjectionEnvironmentCursor
}

const vaultProjectionRoster = `
	FROM iori.environments AS e JOIN iori.applications AS a
	USING (account_id, project_id, application_id)
	CROSS JOIN LATERAL (SELECT ` + applicationConfirmationVersion + ` AS application_version,
		` + environmentConfirmationVersion + ` AS environment_version) AS native
	WHERE e.account_id = $1 AND e.project_id = $2 AND a.confirmed AND e.confirmed`

const vaultProjectionEnvironmentFields = `SELECT e.application_id, e.environment_id,
	COALESCE(native.application_version, pg_catalog.date_trunc('second', a.created_at, 'UTC')),
	COALESCE(native.environment_version, pg_catalog.date_trunc('second', e.created_at, 'UTC'))`

// ReadVaultProjectionEnvironment reads one confirmed Environment and its
// confirmed parent. An absent target also requires WAL confirmation.
func (s *Store) ReadVaultProjectionEnvironment(ctx context.Context, address Address) (VaultProjectionEnvironment, error) {
	const query = vaultProjectionEnvironmentFields + vaultProjectionRoster + `
		AND e.application_id = $3 AND e.environment_id = $4`
	var environment VaultProjectionEnvironment
	var absent bool
	err := s.readVaultProjectionRoster(ctx, address, func(tx pgx.Tx, _ WALApproval) error {
		var err error
		environment, err = scanVaultProjectionEnvironment(tx.QueryRow(ctx, query, address.args()...))
		if errors.Is(err, pgx.ErrNoRows) {
			absent = true
			return nil
		}
		if err != nil {
			return fmt.Errorf("read Vault projection environment: %w", err)
		}
		return nil
	})
	if err != nil {
		return VaultProjectionEnvironment{}, err
	}
	if absent {
		return VaultProjectionEnvironment{}, ErrNotFound
	}
	return environment, nil
}

// ReadVaultProjectionProjectEpoch fingerprints the ordered local roster and its
// exact registration versions. The count and digest share one SQL snapshot.
func (s *Store) ReadVaultProjectionProjectEpoch(ctx context.Context, accountID, projectID string) (VaultProjectionProjectEpoch, error) {
	const query = `SELECT count(*), 'sha256:' || pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
		COALESCE(pg_catalog.json_agg(pg_catalog.json_build_array(
			e.application_id, e.environment_id,
				COALESCE(EXTRACT(EPOCH FROM native.application_version),
					EXTRACT(EPOCH FROM pg_catalog.date_trunc('second', a.created_at, 'UTC'))::bigint),
				COALESCE(EXTRACT(EPOCH FROM native.environment_version),
					EXTRACT(EPOCH FROM pg_catalog.date_trunc('second', e.created_at, 'UTC'))::bigint)
		) ORDER BY e.application_id COLLATE pg_catalog."C", e.environment_id COLLATE pg_catalog."C")::text, '[]'),
		'UTF8')), 'hex')` + vaultProjectionRoster
	address := Address{AccountID: accountID, ProjectID: projectID}
	var epoch VaultProjectionProjectEpoch
	err := s.readVaultProjectionRoster(ctx, address, func(tx pgx.Tx, approval WALApproval) error {
		if err := tx.QueryRow(ctx, query, accountID, projectID).Scan(&epoch.Count, &epoch.Digest); err != nil {
			return fmt.Errorf("read Vault projection Project epoch: %w", err)
		}
		epoch.WALGeneration = approval.Generation
		return nil
	})
	if err != nil {
		return VaultProjectionProjectEpoch{}, err
	}
	return epoch, nil
}

// ReadVaultProjectionEnvironmentPage reads one ordered, WAL-confirmed Project
// page. Callers compare complete roster epochs around any sequence of pages.
func (s *Store) ReadVaultProjectionEnvironmentPage(ctx context.Context, accountID, projectID string,
	after *VaultProjectionEnvironmentCursor, limit int,
) (VaultProjectionEnvironmentPage, error) {
	if limit < 1 || limit > MaxVaultProjectionEnvironmentPage {
		return VaultProjectionEnvironmentPage{}, ErrVaultProjectionEnvironmentCursor
	}
	// Both IDs are nonempty in PostgreSQL, so the empty pair starts the scan.
	var appID, envID string
	if after != nil {
		if after.ApplicationID == "" || after.EnvironmentID == "" {
			return VaultProjectionEnvironmentPage{}, ErrVaultProjectionEnvironmentCursor
		}
		appID, envID = after.ApplicationID, after.EnvironmentID
	}
	const query = vaultProjectionEnvironmentFields + vaultProjectionRoster + `
		AND (e.application_id COLLATE pg_catalog."C", e.environment_id COLLATE pg_catalog."C")
			> ($3::text COLLATE pg_catalog."C", $4::text COLLATE pg_catalog."C")
		ORDER BY e.application_id COLLATE pg_catalog."C", e.environment_id COLLATE pg_catalog."C" LIMIT $5`
	address := Address{AccountID: accountID, ProjectID: projectID}
	page := VaultProjectionEnvironmentPage{Environments: make([]VaultProjectionEnvironment, 0, limit+1)}
	err := s.readVaultProjectionRoster(ctx, address, func(tx pgx.Tx, approval WALApproval) error {
		rows, err := tx.Query(ctx, query, accountID, projectID, appID, envID, limit+1)
		if err != nil {
			return fmt.Errorf("read Vault projection environment page: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			environment, err := scanVaultProjectionEnvironment(rows)
			if err != nil {
				return fmt.Errorf("read Vault projection environment: %w", err)
			}
			page.Environments = append(page.Environments, environment)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("finish Vault projection environment page: %w", err)
		}
		page.WALGeneration = approval.Generation
		return nil
	})
	if err != nil {
		return VaultProjectionEnvironmentPage{}, err
	}
	if len(page.Environments) > limit {
		last := page.Environments[limit-1]
		page.Next = &VaultProjectionEnvironmentCursor{ApplicationID: last.ApplicationID, EnvironmentID: last.EnvironmentID}
		page.Environments = page.Environments[:limit:limit]
	}
	return page, nil
}

func scanVaultProjectionEnvironment(row pgx.Row) (VaultProjectionEnvironment, error) {
	var environment VaultProjectionEnvironment
	if err := row.Scan(&environment.ApplicationID, &environment.EnvironmentID,
		&environment.ApplicationVersion, &environment.EnvironmentVersion); err != nil {
		return VaultProjectionEnvironment{}, err
	}
	environment.ApplicationVersion = environment.ApplicationVersion.UTC()
	environment.EnvironmentVersion = environment.EnvironmentVersion.UTC()
	return environment, nil
}

func (s *Store) readVaultProjectionRoster(ctx context.Context, address Address, read func(pgx.Tx, WALApproval) error) error {
	return withWALApproval(ctx, s.requestPool(ctx), s.authority, pgx.ReadCommitted, pgx.ReadOnly,
		func(tx pgx.Tx, approval WALApproval) (bool, error) {
			if err := scopeTransaction(ctx, tx, address); err != nil {
				return false, err
			}
			err := read(tx, approval)
			return err == nil, err
		}, walConfirmation{flushLocal: true})
}
