// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/tls"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

const (
	cnpgMigrationDatabaseOwner = "postgres"
	cnpgMigrationSchemaOwner   = cnpgMigrationUser
	cnpgMigrationDDLRole       = "iori_schema_migrator"
)

// CNPGMigrationSQLProbe carries the machine credential for an already
// provisioned migration login. The connection must use the independently
// verified primary and leaf from the exact authorized order.
type CNPGMigrationSQLProbe struct {
	DSN string      `json:"-"`
	TLS *tls.Config `json:"-"`
}

func (CNPGMigrationSQLProbe) String() string   { return "[CNPG migration SQL probe redacted]" }
func (CNPGMigrationSQLProbe) GoString() string { return "[CNPG migration SQL probe redacted]" }

// CNPGMigrationSQLIdentity identifies the roles and objects observed in the
// same primary connection. A future revocation authority can drain by the
// exact LoginOID even after the session has executed SET ROLE.
type CNPGMigrationSQLIdentity struct {
	DatabaseOID, SchemaOID, SchemaOwnerOID, MigrationRoleOID, LoginOID uint32
	ValidUntil                                                         time.Time
}

// ConfirmedLease checks the credential-free SQL result against the current
// lease before the delivery authority acknowledges the tenant effect.
func (i CNPGMigrationSQLIdentity) ConfirmedLease(record CNPGMigrationLeaseRecord) bool {
	return record.Valid() && record.open() && i.DatabaseOID != 0 && i.SchemaOID != 0 && i.SchemaOwnerOID != 0 &&
		i.MigrationRoleOID != 0 && i.LoginOID != 0 && i.ValidUntil.Equal(record.Request.ExpiresAt) &&
		(record.Phase != CNPGMigrationIssued || record.LoginOID == i.LoginOID)
}

// VerifySQL checks the installed SQL contract with a fresh connection as the
// exact short-lived login. It uses read-only catalogue reads and SET LOCAL ROLE.
// Continuing through credential delivery requires independent Job/Pod identity
// and a durable reservation. Expiry stops future logins, while revocation must
// also terminate existing sessions.
func (p CNPGMigrationPlan) VerifySQL(ctx context.Context, probe CNPGMigrationSQLProbe) (CNPGMigrationSQLIdentity, error) {
	return p.verifySQL(ctx, probe, pgx.ConnectConfig)
}

type connectCNPGMigrationPostgres func(context.Context, *pgx.ConnConfig) (*pgx.Conn, error)

func (p CNPGMigrationPlan) verifySQL(ctx context.Context, probe CNPGMigrationSQLProbe, connect connectCNPGMigrationPostgres) (CNPGMigrationSQLIdentity, error) {
	var empty CNPGMigrationSQLIdentity
	if ctx == nil || ctx.Err() != nil || p.digest == "" || !time.Now().Before(p.approval.ExpiresAt) {
		return empty, dborderowner.ErrDenied
	}
	config, err := p.postgresConfig(probe)
	if err != nil {
		return empty, err
	}
	ctx, deadline := context.WithDeadline(ctx, p.approval.ExpiresAt)
	defer deadline()
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	conn, err := connect(ctx, config)
	if err != nil {
		return empty, dborderowner.ErrUnavailable
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = conn.Close(cleanup)
	}()
	peer, ok := conn.PgConn().Conn().(*tls.Conn)
	if !ok {
		return empty, dborderowner.ErrDenied
	}
	state := peer.ConnectionState()
	if !state.HandshakeComplete || verifyCNPGPeer(state, p.serverLeaf) != nil ||
		earliestCNPGCertificateExpiry(state.VerifiedChains, state.PeerCertificates[0].NotAfter).Before(p.approval.ExpiresAt) {
		return empty, dborderowner.ErrDenied
	}
	return p.readSQLContract(ctx, conn)
}

func (p CNPGMigrationPlan) postgresConfig(probe CNPGMigrationSQLProbe) (*pgx.ConnConfig, error) {
	database := p.approval.Target.Database
	cluster, err := cnpgOrderPlanClusterName(database.Namespace, database.Order)
	if err != nil || p.login == "" || p.serverLeaf == "" {
		return nil, dborderowner.ErrDenied
	}
	config, err := cnpgPostgresConfig(CNPGMaterialProbe{DSN: probe.DSN, TLS: probe.TLS,
		RequireAuth: "scram-sha-256", ServerLeafDERSHA256: p.serverLeaf})
	if err != nil || config.Host != cluster+"-rw."+database.Namespace.Namespace+".svc" ||
		config.Database != cnpgApplicationDB || config.User != p.login {
		return nil, dborderowner.ErrDenied
	}
	return config, nil
}

func (p CNPGMigrationPlan) readSQLContract(ctx context.Context, conn *pgx.Conn) (CNPGMigrationSQLIdentity, error) {
	var empty CNPGMigrationSQLIdentity
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return empty, dborderowner.ErrUnavailable
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	var identity CNPGMigrationSQLIdentity
	err = tx.QueryRow(ctx, cnpgMigrationSQLContract, p.login, cnpgMigrationDDLRole, cnpgMigrationSchemaOwner, cnpgRuntimeUser,
		cnpgApplicationDB, cnpgApplicationSchema, cnpgMigrationDatabaseOwner, p.approval.ExpiresAt).
		Scan(&identity.DatabaseOID, &identity.SchemaOID, &identity.SchemaOwnerOID, &identity.MigrationRoleOID, &identity.LoginOID)
	if errors.Is(err, pgx.ErrNoRows) {
		return empty, dborderowner.ErrDenied
	}
	if err != nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+cnpgMigrationDDLRole); err != nil {
		return empty, dborderowner.ErrDenied
	}
	var sessionUser, currentUser string
	if err := tx.QueryRow(ctx, "SELECT session_user::text, current_user::text").Scan(&sessionUser, &currentUser); err != nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	if sessionUser != p.login || currentUser != cnpgMigrationDDLRole || !time.Now().Before(p.approval.ExpiresAt) {
		return empty, dborderowner.ErrDenied
	}
	identity.ValidUntil = p.approval.ExpiresAt
	return identity, nil
}

const cnpgMigrationSQLContract = `WITH roles AS (
	SELECT oid, rolname, rolcanlogin, rolinherit, rolvaliduntil,
		NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls) AS restricted
	FROM pg_catalog.pg_roles WHERE rolname IN ($1, $2, $3, $4)
)
SELECT db.oid, ns.oid, owner.oid, migrator.oid, login.oid
FROM pg_catalog.pg_database AS db
JOIN pg_catalog.pg_namespace AS ns ON ns.nspname = $6
JOIN roles AS login ON login.rolname = $1
JOIN roles AS migrator ON migrator.rolname = $2
JOIN roles AS owner ON owner.rolname = $3
JOIN roles AS runtime ON runtime.rolname = $4
WHERE db.datname = $5 AND current_database() = db.datname
	AND session_user = login.rolname AND current_user = login.rolname
	AND NOT pg_catalog.pg_is_in_recovery() AND pg_catalog.current_setting('default_transaction_read_only') = 'off'
	AND pg_catalog.pg_get_userbyid(db.datdba) = $7 AND ns.nspowner = owner.oid
	AND login.rolcanlogin AND NOT login.rolinherit AND login.restricted
	AND login.rolvaliduntil = $8::timestamptz AND login.rolvaliduntil > pg_catalog.clock_timestamp()
	AND NOT owner.rolcanlogin AND NOT owner.rolinherit AND owner.restricted
	AND NOT migrator.rolcanlogin AND NOT migrator.rolinherit AND migrator.restricted
	AND runtime.rolcanlogin AND runtime.restricted
	AND (SELECT count(*) FROM pg_catalog.pg_auth_members AS m WHERE m.member = login.oid) = 1
	AND EXISTS (SELECT FROM pg_catalog.pg_auth_members AS m WHERE m.member = login.oid AND m.roleid = migrator.oid
		AND m.set_option AND NOT m.inherit_option AND NOT m.admin_option)
	AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS m WHERE
		m.member IN (owner.oid, migrator.oid, runtime.oid) OR m.roleid IN (owner.oid, login.oid, runtime.oid)
		OR (m.roleid = migrator.oid AND m.member <> login.oid))
	AND pg_catalog.has_database_privilege(login.oid, db.oid, 'CONNECT')
	AND pg_catalog.has_database_privilege(runtime.oid, db.oid, 'CONNECT')
	AND NOT pg_catalog.has_database_privilege(login.oid, db.oid, 'CREATE,TEMPORARY,CONNECT WITH GRANT OPTION')
	AND NOT pg_catalog.has_database_privilege(migrator.oid, db.oid, 'CREATE,TEMPORARY,CONNECT WITH GRANT OPTION')
	AND NOT pg_catalog.has_database_privilege(runtime.oid, db.oid, 'CREATE,TEMPORARY,CONNECT WITH GRANT OPTION')
	AND NOT EXISTS (SELECT FROM pg_catalog.pg_database AS other WHERE other.oid <> db.oid AND other.datallowconn
		AND pg_catalog.has_database_privilege(login.oid, other.oid, 'CONNECT'))
	AND pg_catalog.has_schema_privilege(migrator.oid, ns.oid, 'USAGE')
	AND pg_catalog.has_schema_privilege(migrator.oid, ns.oid, 'CREATE')
	AND NOT pg_catalog.has_schema_privilege(migrator.oid, ns.oid, 'USAGE WITH GRANT OPTION,CREATE WITH GRANT OPTION')
	AND pg_catalog.has_schema_privilege(runtime.oid, ns.oid, 'USAGE')
	AND NOT pg_catalog.has_schema_privilege(runtime.oid, ns.oid, 'USAGE WITH GRANT OPTION')
	AND NOT pg_catalog.has_schema_privilege(login.oid, ns.oid, 'USAGE')
	AND NOT EXISTS (SELECT FROM pg_catalog.pg_namespace AS other WHERE
		pg_catalog.has_schema_privilege(login.oid, other.oid, 'CREATE') OR pg_catalog.has_schema_privilege(runtime.oid, other.oid, 'CREATE')
		OR (other.oid <> ns.oid AND pg_catalog.has_schema_privilege(migrator.oid, other.oid, 'CREATE')))
	AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc AS routine WHERE routine.prosecdef
		AND routine.proowner IN (login.oid, migrator.oid))`
