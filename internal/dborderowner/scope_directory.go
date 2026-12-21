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

// ConfirmScopeDirectoryReadiness observes the directory login, the API grants
// and the primary WAL boundary without resolving a tenant role. The controller
// supplies the extra catalog checks for enabled features in the same WAL snapshot.
func ConfirmScopeDirectoryReadiness(ctx context.Context, db *pgxpool.Config, wal store.WALAuthority,
	extra ...func(context.Context, store.QueryRower) error,
) error {
	checks := []func(context.Context, store.QueryRower) error{confirmEnrollmentAPIGrants, store.ConfirmDatabaseAPIGrants}
	return observeDirectoryReadiness(ctx, db, wal, append(checks, extra...)...)
}

// The standalone directory has no central API. The installed offer always
// includes both groups of API grants on this same restricted connection.
func observeDirectoryReadiness(ctx context.Context, db *pgxpool.Config, wal store.WALAuthority, grants ...func(context.Context, store.QueryRower) error) error {
	if ctx == nil || db == nil || db.ConnConfig == nil || db.ConnConfig.User != scopeDirectoryLogin || db.ConnConfig.Password != "" || wal == nil {
		return ErrInvalid
	}
	registry, err := openRegistry(ctx, db, Config{}, wal, authorizeDirectorySession)
	if err != nil {
		return ErrUnavailable
	}
	defer registry.Close()
	err = store.WithWAL(ctx, registry.pool, wal, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var allowed bool
		if err := tx.QueryRow(ctx, `SELECT iori_db_order.directory_authorized()`).Scan(&allowed); err != nil || !allowed {
			return false, ErrUnavailable
		}
		for _, observe := range grants {
			if observe == nil || observe(ctx, tx) != nil {
				return false, ErrUnavailable
			}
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

	registry, err := openRegistry(ctx, db, Config{}, wal, authorizeDirectorySession)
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

// Only the authenticated login can see its own TLS client certificate in
// pg_stat_ssl. PostgreSQL enforces the directory ACL inside each lookup.
func authorizeDirectorySession(ctx context.Context, conn *pgx.Conn) error {
	const query = `SELECT session_user = $1 AND current_user = session_user
		AND (pg_catalog.inet_client_addr() IS NULL OR EXISTS (SELECT FROM pg_catalog.pg_stat_ssl AS connection
			WHERE connection.pid = pg_catalog.pg_backend_pid() AND connection.ssl AND connection.client_dn IS NOT NULL))`
	var allowed bool
	if err := conn.QueryRow(ctx, query, scopeDirectoryLogin).Scan(&allowed); err != nil || !allowed {
		return ErrUnavailable
	}
	return nil
}
