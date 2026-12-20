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

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

var ErrDatabaseBindingControlConflict = errors.New("database binding control conflicts with the current assignment or holder")

type DatabaseBindingControl struct {
	InstallationID, Nonce, EnrollmentGeneration string
	Address                                     Address
	AssignmentGeneration, Revision              int64
	WALGeneration                               uint64
	RequestedAt, Deadline                       time.Time
	Request, Result                             []byte
	Holder                                      string
	ClaimedAt, ResultUntil                      time.Time
}

func CheckDatabaseBindingControlStorage(ctx context.Context, pool *pgxpool.Pool) error {
	if ctx == nil || !databasePublicationActivationPool(pool) {
		return ErrDatabaseBindingControlConflict
	}
	const check = `SELECT current_user = session_user AND session_user = 'iori_api' AND bool_and(COALESCE(has_function_privilege(to_regprocedure(signature), 'EXECUTE'),false))
		FROM unnest($1::text[]) AS f(signature)`
	signatures := []string{
		"iori.submit_database_binding_control(iori.database_binding_control)",
		"iori.read_database_binding_control(text,uuid,numeric)",
		"iori.claim_database_binding_control(text,uuid,numeric)",
		"iori.complete_database_binding_control(text,uuid,uuid,numeric,bytea,bytea,timestamptz)",
	}
	var ready bool
	if err := pool.QueryRow(ctx, check, signatures).Scan(&ready); err != nil || !ready {
		return ErrDatabaseBindingControlConflict
	}
	return nil
}

func SubmitDatabaseBindingControl(ctx context.Context, pool *pgxpool.Pool, wal WALAuthority, item DatabaseBindingControl,
	lockPair func(context.Context, pgx.Tx) error,
) error {
	if ctx == nil || wal == nil || !databasePublicationActivationPool(pool) || lockPair == nil ||
		!validDatabaseEnrollmentWitnessScope(item.InstallationID, item.Address, item.Nonce) ||
		!jwsv1.ValidJTI(item.EnrollmentGeneration) || item.AssignmentGeneration < 1 || item.Revision < 1 || item.WALGeneration == 0 ||
		item.RequestedAt.IsZero() || !item.RequestedAt.Before(item.Deadline) || item.Deadline.Sub(item.RequestedAt) > 3*time.Second ||
		len(item.Request) == 0 || len(item.Request) > 16<<10 || len(item.Result) != 0 || item.Holder != "" || !item.ClaimedAt.IsZero() || !item.ResultUntil.IsZero() {
		return ErrDatabaseBindingControlConflict
	}
	ctx, stop := context.WithDeadline(ctx, item.Deadline)
	defer stop()
	const query = `SELECT iori.submit_database_binding_control(ROW($1::text,$2::text,$3::text,$4::text,$5::text,$6::uuid,
		$7::uuid,$8::bigint,$9::bigint,$10::text::numeric,$11::timestamptz,$12::timestamptz,$13::bytea,
		null::uuid,null::timestamptz,null::bytea,null::timestamptz)::iori.database_binding_control)`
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
			return false, ErrDatabaseBindingControlConflict
		}
		return true, nil
	})
}

func ReadDatabaseBindingControl(ctx context.Context, pool *pgxpool.Pool, wal WALAuthority, installation, nonce string) (*DatabaseBindingControl, error) {
	return takeDatabaseBindingControl(ctx, pool, wal, installation, nonce, false)
}

func ClaimDatabaseBindingControl(ctx context.Context, pool *pgxpool.Pool, wal WALAuthority, installation, holder string) (*DatabaseBindingControl, error) {
	return takeDatabaseBindingControl(ctx, pool, wal, installation, holder, true)
}

func takeDatabaseBindingControl(ctx context.Context, pool *pgxpool.Pool, wal WALAuthority, installation, id string, claim bool) (*DatabaseBindingControl, error) {
	if ctx == nil || wal == nil || !databasePublicationActivationPool(pool) || !jwsv1.ValidID(installation) || !jwsv1.ValidJTI(id) {
		return nil, ErrDatabaseBindingControlConflict
	}
	const fields = `SELECT account_id, project_id, application_id, environment_id, nonce::text, enrollment_generation::text,
		assignment_generation, revision, requested_at, expires_at, request, coalesce(holder::text,''), claimed_at, result, result_until FROM `
	query, access := fields+`iori.read_database_binding_control($1,$2,$3::text::numeric)`, pgx.ReadOnly
	if claim {
		query, access = fields+`iori.claim_database_binding_control($1,$2,$3::text::numeric)`, pgx.ReadWrite
	}
	var result *DatabaseBindingControl
	err := WithWALApproval(ctx, pool, wal, pgx.ReadCommitted, access, func(tx pgx.Tx, approved WALApproval) (bool, error) {
		item := DatabaseBindingControl{InstallationID: installation, WALGeneration: approved.Generation}
		var claimed, until *time.Time
		err := tx.QueryRow(ctx, query, installation, id, strconv.FormatUint(approved.Generation, 10)).Scan(
			&item.Address.AccountID, &item.Address.ProjectID, &item.Address.ApplicationID, &item.Address.EnvironmentID,
			&item.Nonce, &item.EnrollmentGeneration, &item.AssignmentGeneration, &item.Revision, &item.RequestedAt, &item.Deadline,
			&item.Request, &item.Holder, &claimed, &item.Result, &until)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if claimed != nil {
			item.ClaimedAt = *claimed
		}
		if until != nil {
			item.ResultUntil = *until
		}
		result = &item
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func CompleteDatabaseBindingControl(ctx context.Context, pool *pgxpool.Pool, wal WALAuthority, item DatabaseBindingControl,
	lockPair func(context.Context, pgx.Tx) error,
) error {
	if ctx == nil || wal == nil || !databasePublicationActivationPool(pool) || lockPair == nil ||
		!validDatabaseEnrollmentWitnessScope(item.InstallationID, item.Address, item.Nonce) ||
		!jwsv1.ValidJTI(item.Holder) || item.WALGeneration == 0 || item.ResultUntil.IsZero() || item.ResultUntil.After(item.Deadline) ||
		len(item.Request) == 0 || len(item.Request) > 16<<10 || len(item.Result) == 0 || len(item.Result) > 16<<10 {
		return ErrDatabaseBindingControlConflict
	}
	ctx, stop := context.WithDeadline(ctx, item.ResultUntil)
	defer stop()
	const query = `SELECT iori.complete_database_binding_control($1,$2,$3,$4::text::numeric,$5,$6,$7)`
	return WithWALApproval(ctx, pool, wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, approved WALApproval) (bool, error) {
		if approved.Generation != item.WALGeneration {
			return false, ErrWALUnavailable
		}
		if err := lockPair(ctx, tx); err != nil {
			return false, err
		}
		var done bool
		err := tx.QueryRow(ctx, query, item.InstallationID, item.Nonce, item.Holder, strconv.FormatUint(item.WALGeneration, 10),
			item.Request, item.Result, item.ResultUntil.Truncate(time.Microsecond)).Scan(&done)
		if err != nil {
			return false, err
		}
		if !done {
			return false, ErrDatabaseBindingControlConflict
		}
		return true, nil
	})
}
