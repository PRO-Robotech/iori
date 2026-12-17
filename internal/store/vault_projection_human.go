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

// MaxVaultHumanProjectionPage bounds one read of the durable human roster.
const MaxVaultHumanProjectionPage = 32

// VaultHumanProjectionWakeupChannel carries an empty, unauthenticated scheduling hint.
const VaultHumanProjectionWakeupChannel = "iori_vault_human_projection"

// ErrVaultHumanProjectionScopeNotEnrolled is a WAL-confirmed roster denial.
var ErrVaultHumanProjectionScopeNotEnrolled = errors.New("Vault human projection scope is not enrolled")

func (s *Store) wakeVaultHumanProjection(ctx context.Context) {
	// The reservation has already committed and passed WAL confirmation.
	// A failed hint has no bearing on the receipt or the next periodic pass.
	hint, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	_, _ = s.requestPool(hint).Exec(hint, `SELECT pg_catalog.pg_notify($1, '')`, VaultHumanProjectionWakeupChannel)
}

// VaultHumanProjectionScope is retained from a human Vault operation.
// It carries neither a grant nor any reference to the item that enrolled it.
type VaultHumanProjectionScope struct {
	Address   Address
	SubjectID string
}

type VaultHumanProjectionPage struct {
	Scopes []VaultHumanProjectionScope
	Next   *VaultHumanProjectionScope
}

// ReadVaultHumanProjectionPage confirms exactly one ordered page for the
// installed primary client. Concurrent enrollments before the cursor can be
// discovered on the next pass because scopes are retained across intent states.
func (s *Store) ReadVaultHumanProjectionPage(ctx context.Context, primaryClient string,
	after *VaultHumanProjectionScope,
) (VaultHumanProjectionPage, error) {
	var position VaultHumanProjectionScope
	if after != nil {
		position = *after
	}
	const query = `SELECT account_id, project_id, application_id, environment_id, subject_id
		FROM iori.vault_human_projection_page($1, $2, $3, $4, $5, $6, $7)
		ORDER BY account_id COLLATE pg_catalog."C", project_id COLLATE pg_catalog."C",
			application_id COLLATE pg_catalog."C", environment_id COLLATE pg_catalog."C", subject_id COLLATE pg_catalog."C"`
	var page VaultHumanProjectionPage
	err := s.protected(ctx, Address{}, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		address := position.Address
		rows, err := tx.Query(ctx, query, primaryClient, address.AccountID, address.ProjectID, address.ApplicationID,
			address.EnvironmentID, position.SubjectID, MaxVaultHumanProjectionPage+1)
		if err != nil {
			return false, fmt.Errorf("read Vault human projection scopes: %w", err)
		}
		page.Scopes, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (VaultHumanProjectionScope, error) {
			var scope VaultHumanProjectionScope
			err := row.Scan(&scope.Address.AccountID, &scope.Address.ProjectID, &scope.Address.ApplicationID,
				&scope.Address.EnvironmentID, &scope.SubjectID)
			return scope, err
		})
		if err != nil {
			return false, fmt.Errorf("collect Vault human projection scopes: %w", err)
		}
		return true, nil
	})
	if err != nil {
		return VaultHumanProjectionPage{}, err
	}
	if len(page.Scopes) > MaxVaultHumanProjectionPage {
		page.Scopes = page.Scopes[:MaxVaultHumanProjectionPage:MaxVaultHumanProjectionPage]
		page.Next = &page.Scopes[MaxVaultHumanProjectionPage-1]
	}
	return page, nil
}

// ReadVaultHumanProjectionScope confirms an exact retained scope. A confirmed
// scope merely admits a separate current candidate or inventory read.
func (s *Store) ReadVaultHumanProjectionScope(ctx context.Context, primaryClient string, scope VaultHumanProjectionScope) (bool, error) {
	var exists bool
	err := s.protected(ctx, scope.Address, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		exists, err = readVaultHumanProjectionScope(ctx, tx, primaryClient, scope.SubjectID)
		return err == nil, err
	})
	return exists && err == nil, err
}

// ReadVaultHumanProjectionGrantIntent checks the retained human scope and then
// reads the exact intent in the same transaction. Both absences and facts
// require remote WAL confirmation.
func (s *Store) ReadVaultHumanProjectionGrantIntent(ctx context.Context, primaryClient string, scope VaultHumanProjectionScope,
	kind, itemID, operationID string,
) (VaultGrantIntent, error) {
	return s.readVaultGrantIntent(ctx, scope.Address, kind, itemID, operationID, func(tx pgx.Tx) (bool, error) {
		return readVaultHumanProjectionScope(ctx, tx, primaryClient, scope.SubjectID)
	})
}

func readVaultHumanProjectionScope(ctx context.Context, tx pgx.Tx, primaryClient, subjectID string) (bool, error) {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT iori.vault_human_projection_scope($1, $2)`, primaryClient, subjectID).Scan(&exists); err != nil {
		return false, fmt.Errorf("read exact Vault human projection scope: %w", err)
	}
	return exists, nil
}

// VaultHumanProjectionRead identifies an already authorized current resource.
// The resource coordinate is used for validation and is not retained.
type VaultHumanProjectionRead struct {
	Scope              VaultHumanProjectionScope
	PrimaryClientID    string
	Kind, ItemID       string
	Version            int64
	RegistrationSource time.Time
	RequireHead        bool
}

// RecordVaultHumanProjectionRead confirms that a scope for an authorized
// value read or reference has been retained, including on exact retry.
func (s *Store) RecordVaultHumanProjectionRead(ctx context.Context, read VaultHumanProjectionRead) error {
	return s.protected(ctx, read.Scope.Address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		var retained bool
		err := tx.QueryRow(ctx, `SELECT iori.record_vault_human_projection_read($1, $2, $3, $4, $5, $6, $7)`,
			read.PrimaryClientID, read.Scope.SubjectID, read.Kind, read.ItemID, read.Version, read.RegistrationSource, read.RequireHead).Scan(&retained)
		if err != nil {
			return false, fmt.Errorf("retain Vault human read projection scope: %w", err)
		}
		if !retained {
			return false, ErrNotFound
		}
		return true, nil
	})
}
