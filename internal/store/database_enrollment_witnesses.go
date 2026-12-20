// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const DatabaseEnrollmentWitnessLimit = 4096

var ErrDatabaseEnrollmentWitnessConflict = errors.New("database enrollment witness conflicts with current scope or report")

// DatabaseEnrollmentWitness stores a pending public audit observation. A
// controller must recover the provider receipt independently before use.
type DatabaseEnrollmentWitness struct {
	InstallationID, EnrollmentGeneration string
	Address                              Address
	AssignmentGeneration, Revision       int64
	ReceiptSHA256                        [sha256.Size]byte
	Nonce                                string
	ObservedAt, SubmitUntil              time.Time
	WALGeneration                        uint64
	Available                            bool
	Payload                              []byte
}

func CheckDatabaseEnrollmentWitnessWrites(ctx context.Context, pool *pgxpool.Pool) error {
	if ctx == nil || pool == nil || pool.Config().ConnConfig.User != "iori_api" {
		return ErrDatabaseEnrollmentWitnessConflict
	}
	const query = `SELECT current_user = session_user AND session_user = 'iori_api'
		AND has_function_privilege(to_regprocedure(
			'iori.submit_database_enrollment_witness(iori.database_enrollment_witnesses,timestamptz)'), 'EXECUTE')`
	var ready bool
	if err := pool.QueryRow(ctx, query).Scan(&ready); err != nil || !ready {
		return ErrDatabaseEnrollmentWitnessConflict
	}
	return nil
}

func CheckDatabaseEnrollmentWitnessReads(ctx context.Context, pool *pgxpool.Pool) error {
	if ctx == nil || pool == nil || pool.Config().ConnConfig.User != "iori_api" {
		return ErrDatabaseEnrollmentWitnessConflict
	}
	const query = `SELECT current_user = session_user AND session_user = 'iori_api'
		AND has_function_privilege(to_regprocedure(
			'iori_database_enrollment.read_witness(text,text,text,text,text,uuid)'), 'EXECUTE')`
	var ready bool
	if err := pool.QueryRow(ctx, query).Scan(&ready); err != nil || !ready {
		return ErrDatabaseEnrollmentWitnessConflict
	}
	return nil
}

func SubmitDatabaseEnrollmentWitness(ctx context.Context, pool *pgxpool.Pool, wal WALAuthority, w DatabaseEnrollmentWitness,
	lockCurrentPair func(context.Context, pgx.Tx) error,
) error {
	if ctx == nil || pool == nil || wal == nil || pool.Config().ConnConfig.User != "iori_api" ||
		lockCurrentPair == nil ||
		!validDatabaseEnrollmentWitnessScope(w.InstallationID, w.Address, w.EnrollmentGeneration) ||
		w.AssignmentGeneration <= 0 || w.Revision <= 0 || w.ReceiptSHA256 == ([sha256.Size]byte{}) || !jwsv1.ValidJTI(w.Nonce) ||
		w.WALGeneration == 0 || !w.ObservedAt.Before(w.SubmitUntil) || len(w.Payload) == 0 || len(w.Payload) > DatabaseEnrollmentWitnessLimit {
		return ErrDatabaseEnrollmentWitnessConflict
	}
	ctx, stop := context.WithDeadline(ctx, w.SubmitUntil)
	defer stop()
	const query = `SELECT iori.submit_database_enrollment_witness(
		ROW($1::text,$2::text,$3::text,$4::text,$5::text,$6::uuid,$7::bigint,$8::bigint,$9::bytea,$10::uuid,
			$11::timestamptz,CASE WHEN $12::boolean THEN 'pending' ELSE 'revoked' END,
			$13::bytea)::iori.database_enrollment_witnesses,$14::timestamptz)`
	return WithWALApproval(ctx, pool, wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, approval WALApproval) (bool, error) {
		if approval.Generation != w.WALGeneration {
			return false, ErrWALUnavailable
		}
		if err := lockCurrentPair(ctx, tx); err != nil {
			return false, err
		}
		var accepted bool
		args := append([]any{w.InstallationID}, w.Address.args()...)
		args = append(args, w.EnrollmentGeneration, w.AssignmentGeneration, w.Revision, w.ReceiptSHA256[:], w.Nonce,
			w.ObservedAt, w.Available, w.Payload, w.SubmitUntil)
		if err := tx.QueryRow(ctx, query, args...).Scan(&accepted); err != nil {
			return false, err
		}
		if !accepted {
			return false, ErrDatabaseEnrollmentWitnessConflict
		}
		return true, nil
	})
}

// ReadDatabaseEnrollmentWitness returns only a currently available candidate.
// Missing, expired and revoked candidates yield nil.
func ReadDatabaseEnrollmentWitness(ctx context.Context, pool *pgxpool.Pool, wal WALAuthority, installation string,
	address Address, generation string,
) ([]byte, error) {
	if ctx == nil || pool == nil || wal == nil || pool.Config().ConnConfig.User != "iori_api" ||
		!validDatabaseEnrollmentWitnessScope(installation, address, generation) {
		return nil, ErrDatabaseEnrollmentWitnessConflict
	}
	const query = `SELECT iori_database_enrollment.read_witness($1,$2,$3,$4,$5,$6)`
	var payload []byte
	err := WithWAL(ctx, pool, wal, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		args := append([]any{installation}, address.args()...)
		if err := tx.QueryRow(ctx, query, append(args, generation)...).Scan(&payload); err != nil {
			return false, err
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return payload, nil
}

func validDatabaseEnrollmentWitnessScope(installation string, a Address, generation string) bool {
	return jwsv1.ValidID(installation) && jwsv1.ValidID(a.AccountID) && jwsv1.ValidID(a.ProjectID) &&
		jwsv1.ValidApplicationID(a.ApplicationID) && jwsv1.ValidEnvironmentID(a.EnvironmentID) && jwsv1.ValidJTI(generation)
}
