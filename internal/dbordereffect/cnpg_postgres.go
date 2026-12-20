// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/jackc/pgx/v5"
)

// VerifyCNPGPostgres confirms the generated credential on the exact CNPG
// primary using a fresh connection. Connection and SQL errors stay private.
func VerifyCNPGPostgres(ctx context.Context, probe CNPGMaterialProbe) (CNPGMaterialSQLIdentity, error) {
	config, err := cnpgPostgresConfig(probe)
	if err != nil || ctx.Err() != nil || (probe.MigrationBootstrap && (!probe.VerifyApplicationACL || probe.ServerLeafDERSHA256 == "")) {
		return CNPGMaterialSQLIdentity{}, ErrUnresolvedCNPGMaterial
	}
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	connection, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return CNPGMaterialSQLIdentity{}, ErrUnresolvedCNPGMaterial
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = connection.Close(cleanup)
	}()
	var identity CNPGMaterialSQLIdentity
	if probe.ServerLeafDERSHA256 != "" {
		peer, ok := connection.PgConn().Conn().(*tls.Conn)
		if !ok {
			return CNPGMaterialSQLIdentity{}, ErrUnresolvedCNPGMaterial
		}
		state := peer.ConnectionState()
		if !state.HandshakeComplete || verifyCNPGPeer(state, probe.ServerLeafDERSHA256) != nil {
			return CNPGMaterialSQLIdentity{}, ErrUnresolvedCNPGMaterial
		}
		leaf := state.PeerCertificates[0]
		identity.ServerLeafDERSHA256 = cnpgCertificateDigest(leaf)
		identity.ServerTLSValidUntil = earliestCNPGCertificateExpiry(state.VerifiedChains, leaf.NotAfter)
	}
	var owner string
	if probe.VerifyApplicationACL {
		owner = cnpgMigrationUser
		if probe.MigrationBootstrap {
			owner = cnpgMigrationDatabaseOwner
		}
	}
	if err := readCNPGPostgresIdentity(ctx, connection, config.Database, config.User, owner, &identity); err != nil {
		return CNPGMaterialSQLIdentity{}, ErrUnresolvedCNPGMaterial
	}
	return identity, nil
}

func readCNPGPostgresIdentity(ctx context.Context, connection *pgx.Conn, database, user, owner string,
	identity *CNPGMaterialSQLIdentity,
) error {
	const query = `SELECT current_database(), session_user::text, current_user::text, NOT pg_catalog.pg_is_in_recovery(),
		NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS role
			WHERE pg_catalog.pg_has_role(current_user, role.oid, 'MEMBER')
			AND (role.rolsuper OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication OR role.rolbypassrls
				OR role.rolname = 'pg_database_owner' OR role.oid = db.datdba OR ($1 AND role.rolname <> current_user)))
		AND (NOT $1 OR (
			pg_catalog.pg_get_userbyid(db.datdba) = $2
			AND pg_catalog.current_setting('transaction_read_only') = 'off'
			AND pg_catalog.has_database_privilege(current_user, db.oid, 'CONNECT')
			AND NOT pg_catalog.has_database_privilege(current_user, db.oid, 'CREATE,TEMPORARY')
			AND EXISTS (SELECT FROM pg_catalog.pg_namespace AS ns WHERE ns.nspname = $3
				AND pg_catalog.pg_get_userbyid(ns.nspowner) = $4
				AND pg_catalog.has_schema_privilege(current_user, ns.oid, 'USAGE')
				AND NOT pg_catalog.has_schema_privilege(current_user, ns.oid, 'CREATE'))))
		FROM pg_catalog.pg_database AS db WHERE db.datname = current_database()`
	applicationACL := owner != ""
	if applicationACL && (database != cnpgApplicationDB || user != cnpgRuntimeUser ||
		(owner != cnpgMigrationUser && owner != cnpgMigrationDatabaseOwner)) {
		return ErrUnresolvedCNPGMaterial
	}
	var restricted bool
	err := connection.QueryRow(ctx, query, applicationACL, owner, cnpgApplicationSchema, cnpgMigrationUser).
		Scan(&identity.Database, &identity.SessionUser, &identity.CurrentUser, &identity.Primary, &restricted)
	if err != nil || ctx.Err() != nil || !identity.Primary || !restricted || identity.Database != database ||
		identity.SessionUser != user || identity.CurrentUser != user {
		return ErrUnresolvedCNPGMaterial
	}
	return nil
}

func cnpgPostgresConfig(probe CNPGMaterialProbe) (*pgx.ConnConfig, error) {
	if probe.RequireAuth != "scram-sha-256" || probe.TLS == nil || probe.TLS.InsecureSkipVerify || probe.TLS.RootCAs == nil ||
		probe.TLS.RootCAs.Equal(x509.NewCertPool()) || probe.TLS.MinVersion < tls.VersionTLS12 ||
		(probe.ServerLeafDERSHA256 != "" && !workloaddelivery.ValidMaterialDigest(probe.ServerLeafDERSHA256)) {
		return nil, ErrUnresolvedCNPGMaterial
	}
	endpoint, err := url.Parse(probe.DSN)
	if err != nil || endpoint.Scheme != "postgresql" || endpoint.Opaque != "" || endpoint.Fragment != "" || endpoint.RawPath != "" ||
		endpoint.User == nil || endpoint.RawQuery != "connect_timeout=5&sslmode=verify-full" {
		return nil, ErrUnresolvedCNPGMaterial
	}
	host, port, err := net.SplitHostPort(endpoint.Host)
	labels := strings.Split(host, ".")
	user, database := endpoint.User.Username(), strings.TrimPrefix(endpoint.Path, "/")
	password, hasPassword := endpoint.User.Password()
	if err != nil || port != "5432" || host != probe.TLS.ServerName || len(labels) != 3 || !strings.HasSuffix(labels[0], "-rw") ||
		!dnsLabel.MatchString(labels[0]) || !dnsLabel.MatchString(labels[1]) || labels[2] != "svc" ||
		!cnpgSQLName.MatchString(user) || !cnpgSQLName.MatchString(database) || !hasPassword || !validCNPGPassword([]byte(password)) {
		return nil, ErrUnresolvedCNPGMaterial
	}
	// Build the driver config without putting the password in its diagnostic
	// connection string. Install each routing, TLS and authentication option.
	config, err := pgx.ParseConfig("sslmode=disable target_session_attrs=any sslnegotiation=postgres channel_binding=prefer")
	if err != nil {
		return nil, ErrUnresolvedCNPGMaterial
	}
	config.Host, config.Port, config.Database = host, 5432, database
	config.User, config.Password, config.RequireAuth = user, password, probe.RequireAuth
	config.Fallbacks = nil
	config.RuntimeParams = map[string]string{"search_path": "pg_catalog, pg_temp"}
	config.ConnectTimeout = 5 * time.Second
	config.TLSConfig = &tls.Config{ServerName: host, RootCAs: probe.TLS.RootCAs.Clone(), MinVersion: probe.TLS.MinVersion}
	if probe.ServerLeafDERSHA256 != "" {
		config.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
			return verifyCNPGPeer(state, probe.ServerLeafDERSHA256)
		}
	}
	return config, nil
}

func verifyCNPGPeer(state tls.ConnectionState, leafDigest string) error {
	if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 || cnpgCertificateDigest(state.PeerCertificates[0]) != leafDigest {
		return ErrUnresolvedCNPGMaterial
	}
	return nil
}
