package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/PRO-Robotech/corelib/db/pgfault"
	"github.com/jackc/pgx/v5"
)

const (
	CreateApplicationRPC = "kacho.cloud.iori.v1.ApplicationService.Create"
	CreateEnvironmentRPC = "kacho.cloud.iori.v1.EnvironmentService.Create"
	ResultReserved       = "reserved"
)

var (
	ErrNameConflict        = errors.New("resource name already exists in parent")
	ErrResourceLimit       = errors.New("parent resource limit exceeded")
	ErrIdempotencyConflict = errors.New("reservation intent differs for the same idempotency key")
)

type ReservationRequest struct {
	// Address contains the canonical tenant and the proposed resource IDs.
	// Environment creation uses the ID of its existing Application.
	Address                                                       Address
	ApplicationName, EnvironmentName                              string
	SubjectID, SubjectKind, ClientID, Key, OperationID, RequestID string
	OwnerAccountID, RecoveryProfile                               string
	// RequestHash covers the original intent, before server-assigned IDs and names.
	RequestHash []byte
	RuleVersion int64
}

// ReserveApplication creates an Application and its initial Environment together.
func (s *Store) ReserveApplication(ctx context.Context, request ReservationRequest) (*Receipt, error) {
	return s.reserve(ctx, request, CreateApplicationRPC)
}

// ReserveEnvironment creates a new Environment in a confirmed Application.
func (s *Store) ReserveEnvironment(ctx context.Context, request ReservationRequest) (*Receipt, error) {
	return s.reserve(ctx, request, CreateEnvironmentRPC)
}

func (s *Store) reserve(ctx context.Context, request ReservationRequest, rpc string) (*Receipt, error) {
	request.OwnerAccountID = receiptOwnerAccount(request.Address, request.OwnerAccountID)
	var receipt *Receipt
	err := s.protected(ctx, request.Address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		if err := lockReservationParent(ctx, tx, request.Address, rpc); err != nil {
			return false, err
		}
		existing, err := findReservationReceipt(ctx, tx, request, rpc)
		if err != nil {
			return false, err
		}
		if existing != nil {
			if existing.OwnerAccountID != request.OwnerAccountID ||
				(existing.RecoveryProfile != "" && existing.ClientID != request.ClientID) {
				return false, ErrNotFound
			}
			if existing.SubjectKind != request.SubjectKind || existing.RuleVersion != request.RuleVersion ||
				existing.RecoveryProfile != request.RecoveryProfile || !bytes.Equal(existing.RequestHash, request.RequestHash) {
				return false, ErrIdempotencyConflict
			}
			receipt = existing
			return true, nil
		}

		committedAt, err := databaseCommitTime(ctx, tx)
		if err != nil {
			return false, err
		}
		if rpc == CreateApplicationRPC {
			if err := insertApplication(ctx, tx, request, committedAt); err != nil {
				return false, err
			}
		}
		if err := insertEnvironment(ctx, tx, request, committedAt); err != nil {
			return false, err
		}
		receipt = &Receipt{
			ID: request.OperationID, Key: request.Key, SubjectID: request.SubjectID, SubjectKind: request.SubjectKind,
			ClientID: request.ClientID, RPC: rpc, Result: ResultReserved, Address: request.Address,
			RequestHash: request.RequestHash, RuleVersion: request.RuleVersion, CommittedAt: committedAt,
			OwnerAccountID: request.OwnerAccountID, RecoveryProfile: request.RecoveryProfile,
		}
		if err := writeReceipt(ctx, tx, *receipt, request.RequestID, nil); err != nil {
			return false, err
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

func lockReservationParent(ctx context.Context, tx pgx.Tx, address Address, rpc string) error {
	if rpc == CreateApplicationRPC {
		if _, err := tx.Exec(ctx, `SELECT iori.lock_project($1, $2)`, address.AccountID, address.ProjectID); err != nil {
			return fmt.Errorf("lock project for application reservation: %w", err)
		}
		return nil
	}
	var confirmed bool
	err := tx.QueryRow(ctx, `SELECT confirmed FROM iori.lock_application($1, $2, $3)`,
		address.AccountID, address.ProjectID, address.ApplicationID).Scan(&confirmed)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !confirmed) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("lock application for environment reservation: %w", err)
	}
	return nil
}

func findReservationReceipt(ctx context.Context, tx pgx.Tx, request ReservationRequest, rpc string) (*Receipt, error) {
	lookup := `SELECT ` + receiptProjection(rpc) + ` FROM iori.operation_receipts
		WHERE (account_id, project_id, subject_id, idempotency_key) = ($1, $2, $3, $4)`
	address := request.Address
	if rpc == CreateApplicationRPC {
		query := lookup + ` AND rpc = '` + CreateApplicationRPC + `'`
		return scanReceiptForRPC(tx.QueryRow(ctx, query, address.AccountID, address.ProjectID, request.SubjectID, request.Key), rpc)
	}
	query := lookup + ` AND rpc = '` + CreateEnvironmentRPC + `' AND application_id = $5`
	return scanReceiptForRPC(tx.QueryRow(ctx, query,
		address.AccountID, address.ProjectID, request.SubjectID, request.Key, address.ApplicationID), rpc)
}

func insertApplication(ctx context.Context, tx pgx.Tx, request ReservationRequest, at time.Time) error {
	const insert = `INSERT INTO iori.applications
		(account_id, project_id, application_id, name, created_at, creator_id, creator_kind, creator_client_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`
	_, err := tx.Exec(ctx, insert, request.Address.AccountID, request.Address.ProjectID, request.Address.ApplicationID,
		request.ApplicationName, at, request.SubjectID, request.SubjectKind, request.ClientID)
	return reservationInsertError("application", err)
}

func insertEnvironment(ctx context.Context, tx pgx.Tx, request ReservationRequest, at time.Time) error {
	const insert = `INSERT INTO iori.environments
		(account_id, project_id, application_id, environment_id, name, created_at, creator_id, creator_kind, creator_client_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`
	_, err := tx.Exec(ctx, insert, append(request.Address.args(),
		request.EnvironmentName, at, request.SubjectID, request.SubjectKind, request.ClientID)...)
	return reservationInsertError("environment", err)
}

func reservationInsertError(resource string, err error) error {
	if err == nil {
		return nil
	}
	fault, schema := schemaFault(err)
	if fault.FromDatabase() {
		if fault.Is(pgfault.Unique) && schema == "iori" {
			switch fault.Constraint {
			case "applications_account_id_project_id_name_key", "environments_account_id_project_id_application_id_name_key":
				return ErrNameConflict
			}
		}
		if fault.Is(pgfault.Check) && fault.Constraint == resource+"_reservation_limit" {
			return ErrResourceLimit
		}
	}
	return fmt.Errorf("write reserved %s: %w", resource, err)
}
