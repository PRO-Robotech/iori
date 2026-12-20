// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

const scopeDirectoryLogin = "iori_db_order_scope_directory"

// ScopeDirectoryConfirm revalidates the exact canonical Kaname registration
// and current installed controller assignment. The trusted resolver supplies
// it from its own authorities. A zero expiry indicates a denied scope.
type ScopeDirectoryConfirm func(context.Context, Scope) (time.Time, error)

// ConfirmScopeDirectoryReadiness verifies the directory login and the
// primary WAL boundary without resolving a tenant role or exposing records.
// A new Environment gets its role pair only after its first assignment.
func ConfirmScopeDirectoryReadiness(ctx context.Context, db *pgxpool.Config, wal store.WALAuthority) error {
	if ctx == nil || db == nil || db.ConnConfig == nil || db.ConnConfig.User != scopeDirectoryLogin || db.ConnConfig.Password != "" || wal == nil {
		return ErrInvalid
	}
	registry, err := openRegistry(ctx, db, Config{}, wal, checkScopeDirectoryRole)
	if err != nil {
		return ErrUnavailable
	}
	defer registry.Close()
	err = store.WithWAL(ctx, registry.pool, wal, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var primary bool
		if err := tx.QueryRow(ctx, `SELECT NOT pg_catalog.pg_is_in_recovery()`).Scan(&primary); err != nil || !primary {
			return false, ErrUnavailable
		}
		return true, nil
	})
	if err != nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

// ResolveScopeDirectory finds the current enrolled provider pair for an exact
// scope. Both authorization checks and independent WAL confirmation must
// succeed before the identities are returned.
func ResolveScopeDirectory(ctx context.Context, db *pgxpool.Config, scope Scope, wal store.WALAuthority,
	confirm ScopeDirectoryConfirm,
) (ScopeEnrollment, error) {
	pair, _, err := resolveScopeDirectory(ctx, db, scope, wal, confirm, false)
	return pair, err
}

func resolveScopeDirectory(ctx context.Context, db *pgxpool.Config, scope Scope, wal store.WALAuthority,
	confirm ScopeDirectoryConfirm, requireQualification bool,
) (ScopeEnrollment, ScopeLogin, error) {
	var noPair ScopeEnrollment
	var noLogin ScopeLogin
	if ctx == nil || db == nil || db.ConnConfig == nil || db.ConnConfig.User != scopeDirectoryLogin || db.ConnConfig.Password != "" ||
		!scope.valid() || wal == nil || confirm == nil {
		return noPair, noLogin, ErrInvalid
	}
	deadline, err := confirmScopeDirectory(ctx, scope, confirm)
	if err != nil {
		return noPair, noLogin, err
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	registry, err := openRegistry(ctx, db, Config{}, wal, checkScopeDirectoryRole)
	if err != nil {
		return noPair, noLogin, err
	}
	defer registry.Close()

	query := `SELECT outcome, coalesce(generation, 0), coalesce(writer_oid, 0::oid), coalesce(writer_name, ''),
		coalesce(reader_oid, 0::oid), coalesce(reader_name, '')`
	pair := ScopeEnrollment{Scope: scope}
	var qualification ScopeLogin
	var outcome string
	destinations := []any{&outcome, &pair.Generation, &pair.Writer.OID, &pair.Writer.Name, &pair.Reader.OID, &pair.Reader.Name}
	if requireQualification {
		query += `, coalesce(qualifier_oid, 0::oid), coalesce(qualifier_name, '')`
		destinations = append(destinations, &qualification.OID, &qualification.Name)
	}
	query += ` FROM iori_db_order.lookup_scope_directory($1,$2,$3,$4,$5)`
	// The SQL lookup takes the shared lifecycle lock before reading. With
	// Read Committed its lookup snapshot is acquired after the lock.
	err = store.WithWAL(ctx, registry.pool, wal, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		err := tx.QueryRow(ctx, query, scopeArgs(scope)...).Scan(destinations...)
		if err != nil {
			return false, ErrUnavailable
		}
		switch outcome {
		case "ok":
			writer, reader, err := ScopeProviderLoginNames(scope, pair.Generation)
			if err != nil || !pair.valid() || pair.Writer.Name != writer || pair.Reader.Name != reader {
				return false, ErrUnavailable
			}
			if requireQualification && !matchesScopeQualificationLogin(pair, qualification) {
				return false, ErrUnavailable
			}
		case "not_found":
			if pair != (ScopeEnrollment{Scope: scope}) || qualification != noLogin {
				return false, ErrUnavailable
			}
		default:
			return false, ErrUnavailable
		}
		return true, nil
	})
	if err != nil {
		return noPair, noLogin, ErrUnavailable
	}
	currentDeadline, err := confirmScopeDirectory(ctx, scope, confirm)
	if err != nil {
		return noPair, noLogin, err
	}
	now := time.Now()
	if !now.Before(deadline) || !now.Before(currentDeadline) || ctx.Err() != nil {
		return noPair, noLogin, ErrUnavailable
	}
	if outcome == "not_found" {
		return noPair, noLogin, ErrNotFound
	}
	return pair, qualification, nil
}

func confirmScopeDirectory(ctx context.Context, scope Scope, confirm ScopeDirectoryConfirm) (time.Time, error) {
	if ctx.Err() != nil {
		return time.Time{}, ErrUnavailable
	}
	until, err := confirm(ctx, scope)
	switch {
	case ctx.Err() != nil:
		return time.Time{}, ErrUnavailable
	case errors.Is(err, ErrDenied):
		return time.Time{}, ErrDenied
	case errors.Is(err, ErrNotFound):
		return time.Time{}, ErrNotFound
	case err != nil:
		return time.Time{}, ErrUnavailable
	case until.IsZero():
		return time.Time{}, ErrDenied
	case !time.Now().Before(until):
		return time.Time{}, ErrUnavailable
	default:
		return until, nil
	}
}

func checkScopeDirectoryRole(ctx context.Context, conn *pgx.Conn) error {
	const query = `SELECT session_user = $1 AND current_user = session_user
		AND (pg_catalog.inet_client_addr() IS NULL OR EXISTS (SELECT FROM pg_catalog.pg_stat_ssl AS connection
			WHERE connection.pid = pg_catalog.pg_backend_pid() AND connection.ssl AND connection.client_dn IS NOT NULL))
		AND EXISTS (SELECT FROM pg_catalog.pg_roles AS role WHERE role.rolname = session_user AND role.rolcanlogin
			AND NOT (role.rolinherit OR role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication)
			AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS membership
				WHERE role.oid IN (membership.member, membership.roleid)))
		AND NOT pg_catalog.has_database_privilege(session_user, current_database(), 'CREATE, TEMPORARY')
		AND pg_catalog.has_schema_privilege(session_user, 'iori_db_order', 'USAGE')
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_namespace AS ns WHERE ns.nspname !~ '^pg_'
			AND pg_catalog.has_schema_privilege(session_user, ns.oid, 'CREATE'))
		AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND (SELECT count(*) = 1 AND pg_catalog.bool_and(fn.prosecdef AND
				fn.proowner = 'iori_db_order_scope_provider'::pg_catalog.regrole AND
				fn.oid = 'iori_db_order.lookup_scope_directory(text,text,text,text,text)'::pg_catalog.regprocedure)
			FROM pg_catalog.pg_proc AS fn JOIN pg_catalog.pg_namespace AS ns ON ns.oid = fn.pronamespace
			WHERE ns.nspname = 'iori_db_order' AND pg_catalog.has_function_privilege(session_user, fn.oid, 'EXECUTE'))
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_class AS rel JOIN pg_catalog.pg_namespace AS ns ON ns.oid = rel.relnamespace
			WHERE ns.nspname !~ '^pg_' AND ns.nspname <> 'information_schema' AND rel.relkind IN ('r', 'p', 'v', 'm', 'f')
			AND pg_catalog.has_schema_privilege(session_user, ns.oid, 'USAGE')
			AND (pg_catalog.has_any_column_privilege(session_user, rel.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
				OR pg_catalog.has_table_privilege(session_user, rel.oid, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')))`
	var allowed bool
	if err := conn.QueryRow(ctx, query, scopeDirectoryLogin).Scan(&allowed); err != nil || !allowed {
		return ErrUnavailable
	}
	return nil
}
