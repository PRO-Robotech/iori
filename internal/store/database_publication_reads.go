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
)

var ErrDatabasePublicationReadConflict = errors.New("database publication read conflicts with the current assignment or holder")

type DatabasePublicationRead struct {
	InstallationID, Nonce, EnrollmentGeneration string
	Address                                     Address
	AssignmentGeneration, Revision              int64
	WALGeneration                               uint64
	RequestedAt, Deadline                       time.Time
	Request, Result                             []byte
	Holder                                      string
	ClaimedAt, ResultUntil                      time.Time
}

func CheckDatabasePublicationReadStorage(ctx context.Context, pool *pgxpool.Pool) error {
	if ctx == nil || !databasePublicationActivationPool(pool) {
		return ErrDatabasePublicationReadConflict
	}
	const check = `SELECT current_user = session_user AND session_user = 'iori_api' AND bool_and(COALESCE(has_function_privilege(to_regprocedure(signature), 'EXECUTE'),false))
		FROM unnest($1::text[]) AS f(signature)`
	signatures := []string{
		"iori.submit_database_publication_read(iori.database_publication_reads)",
		"iori.read_database_publication_read(text,text,text,text,text,uuid,numeric)",
		"iori.claim_database_publication_read(text,text,text,text,text,uuid,numeric)",
		"iori.complete_database_publication_read(text,text,text,text,text,uuid,uuid,numeric,bytea,bytea,timestamptz)",
	}
	var ready bool
	if err := pool.QueryRow(ctx, check, signatures).Scan(&ready); err != nil || !ready {
		return ErrDatabasePublicationReadConflict
	}
	return nil
}

func SubmitDatabasePublicationRead(ctx context.Context, pool *pgxpool.Pool, wal WALAuthority, item DatabasePublicationRead,
	lockPair func(context.Context, pgx.Tx) error,
) error {
	if ctx == nil || wal == nil || !databasePublicationActivationPool(pool) || lockPair == nil ||
		!validDatabaseEnrollmentWitnessScope(item.InstallationID, item.Address, item.Nonce) ||
		!validDatabaseEnrollmentWitnessScope(item.InstallationID, item.Address, item.EnrollmentGeneration) ||
		item.AssignmentGeneration < 1 || item.Revision < 1 || item.WALGeneration == 0 ||
		item.RequestedAt.IsZero() || !item.RequestedAt.Before(item.Deadline) || item.Deadline.Sub(item.RequestedAt) > 3*time.Second ||
		len(item.Request) == 0 || len(item.Request) > 4096 || len(item.Result) != 0 || item.Holder != "" || !item.ClaimedAt.IsZero() || !item.ResultUntil.IsZero() {
		return ErrDatabasePublicationReadConflict
	}
	ctx, stop := context.WithDeadline(ctx, item.Deadline)
	defer stop()
	const query = `SELECT iori.submit_database_publication_read(ROW($1::text,$2::text,$3::text,$4::text,$5::text,$6::uuid,
		$7::uuid,$8::bigint,$9::bigint,$10::text::numeric,$11::timestamptz,$12::timestamptz,$13::bytea,
		null::uuid,null::timestamptz,null::bytea,null::timestamptz)::iori.database_publication_reads)`
	return WithWALApproval(ctx, pool, wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, approved WALApproval) (bool, error) {
		if approved.Generation != item.WALGeneration {
			return false, ErrWALUnavailable
		}
		if err := lockPair(ctx, tx); err != nil {
			return false, err
		}
		args := append([]any{item.InstallationID}, item.Address.args()...)
		args = append(args, item.Nonce, item.EnrollmentGeneration, item.AssignmentGeneration, item.Revision,
			strconv.FormatUint(item.WALGeneration, 10), item.RequestedAt.Truncate(time.Microsecond), item.Deadline.Truncate(time.Microsecond), item.Request)
		var accepted bool
		if err := tx.QueryRow(ctx, query, args...).Scan(&accepted); err != nil {
			return false, err
		}
		if !accepted {
			return false, ErrDatabasePublicationReadConflict
		}
		return true, nil
	})
}

func ReadDatabasePublicationRead(ctx context.Context, pool *pgxpool.Pool, wal WALAuthority, installation string,
	address Address, nonce string,
) (*DatabasePublicationRead, error) {
	return takeDatabasePublicationRead(ctx, pool, wal, installation, address, nonce, false)
}

func ClaimDatabasePublicationRead(ctx context.Context, pool *pgxpool.Pool, wal WALAuthority, installation string,
	address Address, holder string,
) (*DatabasePublicationRead, error) {
	return takeDatabasePublicationRead(ctx, pool, wal, installation, address, holder, true)
}

func takeDatabasePublicationRead(ctx context.Context, pool *pgxpool.Pool, wal WALAuthority, installation string, address Address,
	id string, claim bool,
) (*DatabasePublicationRead, error) {
	if ctx == nil || wal == nil || !databasePublicationActivationPool(pool) || !validDatabaseEnrollmentWitnessScope(installation, address, id) {
		return nil, ErrDatabasePublicationReadConflict
	}
	const fields = `SELECT nonce::text, enrollment_generation::text, assignment_generation, revision,
		requested_at, expires_at, request, coalesce(holder::text,''), claimed_at, result, result_until FROM `
	query, access := fields+`iori.read_database_publication_read($1,$2,$3,$4,$5,$6,$7::text::numeric)`, pgx.ReadOnly
	if claim {
		query, access = fields+`iori.claim_database_publication_read($1,$2,$3,$4,$5,$6,$7::text::numeric)`, pgx.ReadWrite
	}
	var result *DatabasePublicationRead
	err := WithWALApproval(ctx, pool, wal, pgx.ReadCommitted, access, func(tx pgx.Tx, approved WALApproval) (bool, error) {
		args := append([]any{installation}, address.args()...)
		item := DatabasePublicationRead{InstallationID: installation, Address: address, WALGeneration: approved.Generation}
		var claimed, until *time.Time
		err := tx.QueryRow(ctx, query, append(args, id, strconv.FormatUint(approved.Generation, 10))...).Scan(&item.Nonce,
			&item.EnrollmentGeneration, &item.AssignmentGeneration, &item.Revision, &item.RequestedAt, &item.Deadline,
			&item.Request, &item.Holder, &claimed, &item.Result, &until)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if until != nil {
			item.ResultUntil = *until
		}
		if claimed != nil {
			item.ClaimedAt = *claimed
		}
		result = &item
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func CompleteDatabasePublicationRead(ctx context.Context, pool *pgxpool.Pool, wal WALAuthority, item DatabasePublicationRead,
	lockPair func(context.Context, pgx.Tx) error,
) error {
	if ctx == nil || wal == nil || !databasePublicationActivationPool(pool) || lockPair == nil ||
		!validDatabaseEnrollmentWitnessScope(item.InstallationID, item.Address, item.Nonce) ||
		!validDatabaseEnrollmentWitnessScope(item.InstallationID, item.Address, item.Holder) ||
		item.WALGeneration == 0 || item.ResultUntil.IsZero() || item.ResultUntil.After(item.Deadline) ||
		len(item.Request) == 0 || len(item.Request) > 4096 || len(item.Result) == 0 || len(item.Result) > 8192 {
		return ErrDatabasePublicationReadConflict
	}
	ctx, stop := context.WithDeadline(ctx, item.ResultUntil)
	defer stop()
	const query = `SELECT iori.complete_database_publication_read($1,$2,$3,$4,$5,$6,$7,$8::text::numeric,$9,$10,$11)`
	return WithWALApproval(ctx, pool, wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, approved WALApproval) (bool, error) {
		if approved.Generation != item.WALGeneration {
			return false, ErrWALUnavailable
		}
		if err := lockPair(ctx, tx); err != nil {
			return false, err
		}
		args := append([]any{item.InstallationID}, item.Address.args()...)
		args = append(args, item.Nonce, item.Holder, strconv.FormatUint(item.WALGeneration, 10), item.Request, item.Result,
			item.ResultUntil.Truncate(time.Microsecond))
		var done bool
		if err := tx.QueryRow(ctx, query, args...).Scan(&done); err != nil {
			return false, err
		}
		if !done {
			return false, ErrDatabasePublicationReadConflict
		}
		return true, nil
	})
}
