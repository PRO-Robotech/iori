// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const ResultRetired = "retired"

var (
	ErrRetirementDependencies = errors.New("environment has dependencies or is its application's first environment")
	ErrRetirementSuspend      = errors.New("the current environment revision needs a verified suspension")
	ErrRetirementRevision     = errors.New("the environment revision changed")
	ErrRetirementWithdrawal   = errors.New("environment withdrawal has not been confirmed")
)

type EnvironmentDeletionIntent struct {
	Address
	OperationID, SubjectID, ClientID, StatusOperationID string
	Revision, Generation                                int64
	SourceVersion, PreparedAt                           time.Time
	WithdrawnAt                                         *time.Time
}

func (s *Store) ReadEnvironmentDeletionIntent(ctx context.Context, address Address) (*EnvironmentDeletionIntent, error) {
	var intent *EnvironmentDeletionIntent
	err := s.protected(ctx, address, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		intent, err = readEnvironmentDeletionIntent(ctx, tx, address)
		return true, err
	})
	return intent, err
}

func readEnvironmentDeletionIntent(ctx context.Context, tx pgx.Tx, address Address) (*EnvironmentDeletionIntent, error) {
	const query = `SELECT operation_id, subject_id, client_id, status_operation_id, revision, generation,
		source_version, prepared_at, withdrawn_at FROM iori.environment_deletion_intents
		WHERE (account_id, project_id, application_id, environment_id) = ($1,$2,$3,$4)`
	intent := EnvironmentDeletionIntent{Address: address}
	err := tx.QueryRow(ctx, query, address.args()...).Scan(&intent.OperationID, &intent.SubjectID, &intent.ClientID,
		&intent.StatusOperationID, &intent.Revision, &intent.Generation, &intent.SourceVersion, &intent.PreparedAt, &intent.WithdrawnAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	intent.SourceVersion = intent.SourceVersion.UTC()
	intent.PreparedAt = intent.PreparedAt.UTC()
	return &intent, nil
}

func (s *Store) PrepareEnvironmentDeletion(ctx context.Context, requested EnvironmentDeletionIntent) (*EnvironmentDeletionIntent, error) {
	var intent *EnvironmentDeletionIntent
	err := s.protected(ctx, requested.Address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		// The application lock serializes this transition with name allocation and confirmation.
		if err := lockReservationParent(ctx, tx, requested.Address, CreateEnvironmentRPC); err != nil {
			return false, err
		}
		existing, err := readEnvironmentDeletionIntent(ctx, tx, requested.Address)
		if err != nil {
			return false, err
		}
		if existing != nil {
			if existing.SubjectID != requested.SubjectID || existing.ClientID != requested.ClientID {
				return false, ErrNotFound
			}
			if existing.Revision != requested.Revision {
				return false, ErrRetirementRevision
			}
			intent = existing
			return true, nil
		}

		const insert = `INSERT INTO iori.environment_deletion_intents
			(account_id, project_id, application_id, environment_id, operation_id, subject_id, client_id,
			 status_operation_id, revision, generation, source_version, prepared_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,clock_timestamp()) RETURNING prepared_at`
		args := append(requested.Address.args(), requested.OperationID, requested.SubjectID, requested.ClientID,
			requested.StatusOperationID, requested.Revision, requested.Generation, requested.SourceVersion)
		if err := tx.QueryRow(ctx, insert, args...).Scan(&requested.PreparedAt); err != nil {
			return false, retirementError(err)
		}
		requested.PreparedAt = requested.PreparedAt.UTC()
		intent = &requested
		return true, nil
	})
	return intent, err
}

func (s *Store) CompleteEnvironmentDeletion(ctx context.Context, intent EnvironmentDeletionIntent, request ReservationRequest, withdrawn time.Time) (*Receipt, error) {
	var result *Receipt
	err := s.protected(ctx, intent.Address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		if err := lockReservationParent(ctx, tx, intent.Address, CreateEnvironmentRPC); err != nil {
			return false, err
		}
		const lookup = `SELECT ` + receiptColumns + ` FROM iori.operation_receipts
			WHERE (account_id, project_id, application_id, environment_id, operation_id, rpc) =
			      ($1,$2,$3,$4,$5,'` + DeleteEnvironmentRPC + `')`
		existing, err := scanReceipt(tx.QueryRow(ctx, lookup, append(intent.Address.args(), intent.OperationID)...))
		if err != nil {
			return false, err
		}
		if existing != nil {
			if existing.SubjectID != request.SubjectID || existing.ClientID != request.ClientID ||
				existing.Result != ResultRetired || existing.Revision != intent.Revision {
				return false, ErrNotFound
			}
			result = existing
			return true, nil
		}
		var recorded bool
		if err := tx.QueryRow(ctx, `SELECT iori.record_environment_withdrawal($1,$2,$3,$4)`,
			intent.OperationID, request.SubjectID, request.ClientID, withdrawn).Scan(&recorded); err != nil {
			return false, err
		}
		if !recorded {
			return false, ErrRetirementWithdrawal
		}
		committedAt, err := databaseCommitTime(ctx, tx)
		if err != nil {
			return false, err
		}
		receipt := Receipt{ID: intent.OperationID, Key: request.Key, SubjectID: request.SubjectID,
			SubjectKind: request.SubjectKind, ClientID: request.ClientID, RPC: DeleteEnvironmentRPC,
			Result: ResultRetired, Address: intent.Address, Revision: intent.Revision,
			RequestHash: request.RequestHash, RuleVersion: request.RuleVersion, CommittedAt: committedAt,
			OwnerAccountID: receiptOwnerAccount(intent.Address, request.OwnerAccountID)}
		if err := writeReceipt(ctx, tx, receipt, request.RequestID, nil); err != nil {
			return false, retirementError(err)
		}
		result = &receipt
		return true, nil
	})
	return result, err
}

func retirementError(err error) error {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.SchemaName != "iori" {
		return err
	}
	switch pgErr.ConstraintName {
	case "discard_environment_not_found":
		return ErrNotFound
	case "retirement_revision_changed":
		return ErrRetirementRevision
	case "retirement_dependencies":
		return ErrRetirementDependencies
	case "retirement_suspend_required":
		return ErrRetirementSuspend
	case "retirement_withdrawal_missing":
		return ErrRetirementWithdrawal
	}
	return err
}
