// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const DatabasePublicationActivationLimit = 16 << 10

var ErrDatabasePublicationActivationConflict = errors.New("database publication activation conflicts with the current order or writer")

// DatabasePublicationActivation holds an exact, public, time-limited receipt
// for the current scoped writer. It does not grant either provider lease.
type DatabasePublicationActivation struct {
	InstallationID, RequestID, EnrollmentGeneration, WriterSessionID string
	Address                                                          Address
	AssignmentGeneration, Revision                                   int64
	WALGeneration                                                    uint64
	ObservedAt, ExpiresAt                                            time.Time
	Payload                                                          []byte
}

func CheckDatabasePublicationActivationStorage(ctx context.Context, pool *pgxpool.Pool) error {
	if ctx == nil || !databasePublicationActivationPool(pool) {
		return ErrDatabasePublicationActivationConflict
	}
	const query = `SELECT current_user = session_user AND session_user = 'iori_api'
		AND has_function_privilege(to_regprocedure('iori.record_database_publication_activation(iori.database_publication_activations,boolean)'), 'EXECUTE')
		AND has_function_privilege(to_regprocedure('iori.read_database_publication_activation(text,text,text,text,text,uuid,numeric)'), 'EXECUTE')`
	var ready bool
	if err := pool.QueryRow(ctx, query).Scan(&ready); err != nil || !ready {
		return ErrDatabasePublicationActivationConflict
	}
	return nil
}

// RecordDatabasePublicationActivation submits a pending receipt or completes
// the identical, unexpired receipt after the writer's confirmed transaction.
// An exact repeat returns the existing state without extending the deadline.
func RecordDatabasePublicationActivation(ctx context.Context, pool *pgxpool.Pool, wal WALAuthority,
	activation DatabasePublicationActivation, complete bool, lockCurrentPair func(context.Context, pgx.Tx) error,
) (bool, error) {
	if ctx == nil || !databasePublicationActivationPool(pool) || wal == nil || lockCurrentPair == nil ||
		!validDatabaseEnrollmentWitnessScope(activation.InstallationID, activation.Address, activation.EnrollmentGeneration) ||
		!databaseidentity.ValidRequestID(activation.RequestID) || !jwsv1.ValidJTI(activation.WriterSessionID) ||
		activation.AssignmentGeneration < 1 || activation.Revision < 1 || activation.WALGeneration == 0 ||
		activation.ObservedAt.IsZero() || !activation.ObservedAt.Before(activation.ExpiresAt) ||
		activation.ExpiresAt.Sub(activation.ObservedAt) > 3*time.Second ||
		len(activation.Payload) == 0 || len(activation.Payload) > DatabasePublicationActivationLimit {
		return false, ErrDatabasePublicationActivationConflict
	}
	ctx, stop := context.WithDeadline(ctx, activation.ExpiresAt)
	defer stop()
	const query = `SELECT iori.record_database_publication_activation(
		ROW($1::text,$2::text,$3::text,$4::text,$5::text,$6::text,$7::uuid,$8::uuid,$9::bigint,$10::bigint,
			$11::text::numeric,$12::timestamptz,$13::timestamptz,$14::bytea,false)::iori.database_publication_activations,$15::boolean)`
	var completed bool
	err := WithWALApproval(ctx, pool, wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, approval WALApproval) (bool, error) {
		if approval.Generation != activation.WALGeneration {
			return false, ErrWALUnavailable
		}
		if err := lockCurrentPair(ctx, tx); err != nil {
			return false, err
		}
		args := append([]any{activation.InstallationID}, activation.Address.args()...)
		args = append(args, activation.RequestID, activation.EnrollmentGeneration, activation.WriterSessionID,
			activation.AssignmentGeneration, activation.Revision, strconv.FormatUint(activation.WALGeneration, 10),
			activation.ObservedAt.Truncate(time.Microsecond), activation.ExpiresAt.Truncate(time.Microsecond), activation.Payload, complete)
		var state *string
		if err := tx.QueryRow(ctx, query, args...).Scan(&state); err != nil {
			return false, err
		}
		if state == nil || (*state != "completed" && (complete || *state != "pending")) {
			return false, ErrDatabasePublicationActivationConflict
		}
		completed = *state == "completed"
		return true, nil
	})
	return err == nil && completed, err
}

func ReadDatabasePublicationActivation(ctx context.Context, pool *pgxpool.Pool, wal WALAuthority, installation string,
	address Address, writerSessionID string,
) ([]byte, error) {
	if ctx == nil || !databasePublicationActivationPool(pool) || wal == nil ||
		!validDatabaseEnrollmentWitnessScope(installation, address, writerSessionID) {
		return nil, ErrDatabasePublicationActivationConflict
	}
	const query = `SELECT iori.read_database_publication_activation($1,$2,$3,$4,$5,$6,$7::text::numeric)`
	var payload []byte
	err := WithWALApproval(ctx, pool, wal, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx, approval WALApproval) (bool, error) {
		args := append([]any{installation}, address.args()...)
		if err := tx.QueryRow(ctx, query, append(args, writerSessionID, strconv.FormatUint(approval.Generation, 10))...).Scan(&payload); err != nil {
			return false, err
		}
		return len(payload) != 0, nil
	})
	if err != nil {
		return nil, err
	}
	return payload, nil
}

func databasePublicationActivationPool(pool *pgxpool.Pool) bool {
	return pool != nil && pool.Config().ConnConfig.User == "iori_api"
}
