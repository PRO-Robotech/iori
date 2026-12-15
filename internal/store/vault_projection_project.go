// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// MaxVaultProjectionEnvironments bounds a complete Project inventory.
const MaxVaultProjectionEnvironments = 128

// VaultProjectionEnvironment identifies locally confirmed reservations for
// which the reconciler must still obtain live Kaname registration evidence.
type VaultProjectionEnvironment struct {
	ApplicationID, EnvironmentID           string
	ApplicationVersion, EnvironmentVersion time.Time
}

// ReadVaultProjectionEnvironments reads the full confirmed App/Env roster for
// one exact Account and Project. Even an empty roster requires WAL approval.
func (s *Store) ReadVaultProjectionEnvironments(ctx context.Context, accountID, projectID string) ([]VaultProjectionEnvironment, error) {
	if accountID == "" || projectID == "" {
		return nil, ErrNotFound
	}
	const query = `SELECT e.application_id, e.environment_id, a.created_at, e.created_at
		FROM iori.environments AS e JOIN iori.applications AS a
		USING (account_id, project_id, application_id)
		WHERE e.account_id = $1 AND e.project_id = $2 AND a.confirmed AND e.confirmed
		ORDER BY e.application_id COLLATE "C", e.environment_id COLLATE "C" LIMIT $3`
	address := Address{AccountID: accountID, ProjectID: projectID}
	result := make([]VaultProjectionEnvironment, 0)
	err := s.protected(ctx, address, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		rows, err := tx.Query(ctx, query, accountID, projectID, MaxVaultProjectionEnvironments+1)
		if err != nil {
			return false, fmt.Errorf("read Vault projection environments: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var environment VaultProjectionEnvironment
			if err := rows.Scan(&environment.ApplicationID, &environment.EnvironmentID,
				&environment.ApplicationVersion, &environment.EnvironmentVersion); err != nil {
				return false, fmt.Errorf("read Vault projection environment: %w", err)
			}
			environment.ApplicationVersion = environment.ApplicationVersion.UTC().Truncate(time.Second)
			environment.EnvironmentVersion = environment.EnvironmentVersion.UTC().Truncate(time.Second)
			result = append(result, environment)
		}
		if err := rows.Err(); err != nil {
			return false, fmt.Errorf("finish Vault projection environment inventory: %w", err)
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	if len(result) > MaxVaultProjectionEnvironments {
		return nil, ErrResourceLimit
	}
	return result, nil
}
