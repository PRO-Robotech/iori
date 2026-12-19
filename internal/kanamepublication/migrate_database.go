// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanamepublication

import (
	"context"
	"crypto/tls"
	"errors"
	"net"

	"github.com/PRO-Robotech/corelib/dbready"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The original MIGRATOR_DSN selects the database's default search path. The
// baseline creates the Kaname schema itself and Goose may create its ledger
// in public. An existing ledger must resolve on the effective search path.
const migrationDatabaseSQL = `
SELECT pg_catalog.current_database() = $1 AND current_user = $2 AND session_user = $2
       AND EXISTS (SELECT 1 FROM pg_catalog.pg_database AS db
                   WHERE db.datname = $1 AND pg_catalog.pg_get_userbyid(db.datdba) = $2),
       EXISTS (SELECT 1 FROM pg_catalog.pg_stat_ssl AS connection
               WHERE pid = pg_catalog.pg_backend_pid() AND ssl AND client_dn IS NOT NULL),
       NOT pg_catalog.pg_is_in_recovery(),
       pg_catalog.current_setting('transaction_read_only') = 'off'
         AND pg_catalog.current_setting('default_transaction_isolation') = 'read committed',
       EXISTS (SELECT 1 FROM pg_catalog.pg_namespace AS active
               WHERE active.nspname = pg_catalog.current_schema() AND active.nspname IN ('kaname', 'public')
                 AND pg_catalog.has_schema_privilege(active.oid, 'USAGE')
                 AND pg_catalog.has_schema_privilege(active.oid, 'CREATE'))
       AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace AS ns
                       WHERE ns.nspname = 'kaname' AND pg_catalog.pg_get_userbyid(ns.nspowner) <> $2)
       AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_class AS ledger
           JOIN pg_catalog.pg_namespace AS ns ON ns.oid = ledger.relnamespace
           WHERE ledger.relname = 'goose_db_version'
             AND (ns.nspname IN ('kaname', 'public') OR ledger.oid = pg_catalog.to_regclass('goose_db_version'))
             AND (ns.nspname NOT IN ('kaname', 'public') OR ledger.relkind <> 'r'
               OR pg_catalog.pg_get_userbyid(ledger.relowner) <> $2
               OR ledger.oid IS DISTINCT FROM pg_catalog.to_regclass('goose_db_version')))
`

type migrationDatabaseIssue struct {
	phase, reason, sqlState string
	retry                   bool
}

func (issue migrationDatabaseIssue) String() string {
	detail := "phase=" + issue.phase + " reason=" + issue.reason
	if issue.sqlState != "" {
		detail += " SQLSTATE=" + issue.sqlState
	}
	return detail
}

func probeMigrationConnection(ctx context.Context, cfg *pgx.ConnConfig) migrationDatabaseIssue {
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return migrationDatabaseFailure("connect", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	return verifyMigrationDatabase(ctx, conn)
}

type migrationDatabaseReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func verifyMigrationDatabase(ctx context.Context, conn migrationDatabaseReader) migrationDatabaseIssue {
	var identity, mutualTLS, primary, session, schema bool
	err := conn.QueryRow(ctx, migrationDatabaseSQL, "kaname", databaseUser).Scan(&identity, &mutualTLS, &primary, &session, &schema)
	switch {
	case err != nil:
		return migrationDatabaseFailure("query", err)
	case !identity:
		return migrationDatabaseIssue{phase: "query", reason: "database_or_owner"}
	case !mutualTLS:
		return migrationDatabaseIssue{phase: "query", reason: "client_certificate"}
	case !primary:
		return migrationDatabaseIssue{phase: "query", reason: "standby", retry: true}
	case !session:
		return migrationDatabaseIssue{phase: "query", reason: "session_settings"}
	case !schema:
		return migrationDatabaseIssue{phase: "query", reason: "schema_or_ledger"}
	default:
		return migrationDatabaseIssue{}
	}
}

func migrationDatabaseFailure(phase string, err error) migrationDatabaseIssue {
	issue := migrationDatabaseIssue{phase: phase, reason: "rejected"}
	var server *pgconn.PgError
	if errors.As(err, &server) {
		if databaseSQLState.MatchString(server.Code) {
			issue.sqlState = server.Code
		}
		issue.retry = dbready.IsNotReady(server)
		if issue.retry {
			issue.reason = "unavailable"
		}
		return issue
	}
	var certificate *tls.CertificateVerificationError
	var records tls.RecordHeaderError
	var network *net.OpError
	switch {
	case errors.As(err, &certificate), errors.As(err, &records):
		issue.reason = "tls_verification"
	case errors.As(err, &network) && network.Op == "remote error":
		issue.reason = "tls_rejected"
	case errors.Is(err, context.DeadlineExceeded), pgconn.Timeout(err):
		issue.reason, issue.retry = "attempt_timeout", true
	case dbready.IsNotReady(err):
		issue.reason, issue.retry = "unavailable", true
	}
	return issue
}
