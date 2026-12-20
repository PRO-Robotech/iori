// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// CNPGMigrationMachineTLS comes from the protected, order-specific certificate
// reader. Frozen includes the original Certificate and Secret lifetimes.
// Client represents the current independently observed certificate revision.
type CNPGMigrationMachineTLS struct {
	Profile             CNPGOrderPlanProfile
	Frozen              CNPGMigrationNativeObservation
	Client              CNPGMigrationClientObservation
	ClientPair          tls.Certificate `json:"-"`
	PublicCA            []byte
	ServerLeafDERSHA256 string
}

func (CNPGMigrationMachineTLS) String() string   { return "[CNPG migration machine TLS redacted]" }
func (CNPGMigrationMachineTLS) GoString() string { return "[CNPG migration machine TLS redacted]" }

// ReadCNPGMigrationMachineTLS verifies the current native Cluster UID, frozen
// plan, and exact cert-manager Certificate/Request/Secret in the installed
// context. During retirement it can observe the exact historical order.
type ReadCNPGMigrationMachineTLS func(context.Context, CNPGMigrationDatabase) (CNPGMigrationMachineTLS, error)

func (b *CNPGMigrationBroker) open(ctx context.Context, database CNPGMigrationDatabase, serverLeaf string) (*pgx.Conn, *pgx.ConnConfig, []byte, error) {
	materials, err := b.readTLS(ctx, database)
	if err != nil || ctx.Err() != nil {
		return nil, nil, nil, migrationBrokerError(err)
	}
	config, client, err := materials.brokerConfig(database, serverLeaf)
	if err != nil {
		return nil, nil, nil, err
	}
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return nil, nil, nil, dborderowner.ErrUnavailable
	}
	if err := verifyCNPGMigrationBrokerSession(ctx, conn, client); err != nil {
		closeCNPGMigrationBroker(ctx, conn)
		return nil, nil, nil, err
	}
	return conn, config, bytes.Clone(materials.PublicCA), nil
}

func (m CNPGMigrationMachineTLS) brokerConfig(database CNPGMigrationDatabase, serverLeaf string) (*pgx.ConnConfig, *x509.Certificate, error) {
	targets, err := CNPGMigrationOrderTargets(m.Profile, database.Order)
	ca := m.Profile.AccountCA
	client, frozen := m.Client, m.Frozen
	now := time.Now()
	_, root, ok := publicCNPGCA(m.PublicCA, now)
	if err != nil || m.Profile.Namespace != database.Namespace || !ok || cnpgCertificateDigest(root) != ca.RootDERSHA256 ||
		!workloaddelivery.ValidMaterialDigest(m.ServerLeafDERSHA256) ||
		(serverLeaf != "" && m.ServerLeafDERSHA256 != serverLeaf) ||
		!client.matches(targets.Broker, ca, now) || client.Secret != frozen.Broker.Secret || client.Certificate != frozen.Broker.Certificate ||
		client.IssuerUID != frozen.Broker.IssuerUID || frozen.Broker.Target != targets.Broker ||
		frozen.ServerTLSSecret.Name != targets.ServerTrust.TLSSecret.Name || !distinctMaterialUIDs(client.Secret.UID, client.Certificate.UID, client.Request.UID,
		client.IssuerUID, frozen.ServerTLSSecret.UID, frozen.Replication.Secret.UID, ca.CASecret.UID, database.Namespace.NamespaceUID) {
		return nil, nil, dborderowner.ErrDenied
	}
	pair := m.ClientPair
	if len(pair.Certificate) == 0 || len(pair.Certificate) > 4 || pair.PrivateKey == nil {
		return nil, nil, dborderowner.ErrDenied
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	var leaf *x509.Certificate
	for i, der := range pair.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, dborderowner.ErrDenied
		}
		if i == 0 {
			leaf = cert
		} else {
			intermediates.AddCert(cert)
		}
	}
	if leaf.IsCA || len(leaf.DNSNames) != 0 || len(leaf.URIs) != 0 || len(leaf.EmailAddresses) != 0 || len(leaf.IPAddresses) != 0 ||
		leaf.Subject.String() != "CN="+targets.Broker.CommonName || !leaf.NotAfter.Equal(client.NotAfter) ||
		cnpgCertificateDigest(leaf) != client.LeafDERSHA256 || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		return nil, nil, dborderowner.ErrDenied
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, nil, dborderowner.ErrDenied
	}
	pair.Leaf = leaf
	config, err := pgx.ParseConfig("sslmode=disable target_session_attrs=any sslnegotiation=postgres channel_binding=disable")
	if err != nil {
		return nil, nil, dborderowner.ErrUnavailable
	}
	config.Host, config.Port, config.Database = targets.ServerTrust.ServerDNS, 5432, cnpgApplicationDB
	config.User, config.Password, config.RequireAuth = CNPGMigrationBrokerRole, "", "none"
	config.Fallbacks = nil
	config.ConnectTimeout = 5 * time.Second
	config.RuntimeParams = map[string]string{"search_path": "pg_catalog, pg_temp"}
	config.TLSConfig = &tls.Config{ServerName: config.Host, RootCAs: roots, MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair},
		VerifyConnection: func(state tls.ConnectionState) error { return verifyCNPGPeer(state, m.ServerLeafDERSHA256) }}
	return config, leaf, nil
}

func verifyCNPGMigrationBrokerSession(ctx context.Context, conn *pgx.Conn, leaf *x509.Certificate) error {
	bodies := make([]string, 0, 4)
	for _, name := range []string{"ceiling", "issue", "disable", "drain"} {
		marker := "$" + name + "$"
		_, raw, found := strings.Cut(cnpgMigrationBootstrapSQL, "AS "+marker)
		body, _, end := strings.Cut(raw, marker+";")
		if !found || !end {
			return dborderowner.ErrUnavailable
		}
		bodies = append(bodies, fmt.Sprintf("%x", sha256.Sum256([]byte(body))))
	}
	const query = `WITH installed AS (
	    SELECT routine.*, pg_catalog.pg_get_userbyid(routine.proowner) AS owner
	    FROM pg_catalog.pg_proc AS routine
	    JOIN pg_catalog.pg_namespace AS ns ON ns.oid = routine.pronamespace
	    WHERE ns.nspname = 'iori_migration'
	), expected(oid, hash) AS (
	    VALUES (pg_catalog.to_regprocedure('iori_migration.enforce_role_ceiling()')::oid, $4::text),
	        (pg_catalog.to_regprocedure('iori_migration.issue(uuid,text,text,uuid,uuid,timestamptz,text)')::oid, $5::text),
	        (pg_catalog.to_regprocedure('iori_migration.disable(uuid,text,text,uuid,uuid)')::oid, $6::text),
	        (pg_catalog.to_regprocedure('iori_migration.drain(uuid,text,text,uuid,uuid)')::oid, $7::text)
	)
	SELECT current_database() = 'application' AND current_user = $1 AND session_user = $1
	    AND NOT pg_catalog.pg_is_in_recovery()
	    AND pg_catalog.current_setting('max_prepared_transactions')::integer = 0
	    AND ssl AND client_dn = $2 AND client_serial::text = $3
	    AND EXISTS (SELECT FROM pg_catalog.pg_roles AS r WHERE r.rolname = $1 AND r.rolcanlogin
	        AND NOT (r.rolinherit OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls)
	        AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS m WHERE m.member = r.oid OR m.roleid = r.oid))
	    AND (SELECT count(*) FROM installed) = 4
	    AND (SELECT count(*) FROM installed AS routine JOIN expected USING (oid)
	        WHERE routine.prosecdef AND routine.owner = 'postgres'
	        AND routine.proconfig = ARRAY['search_path=pg_catalog, pg_temp']::text[]
	        AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(routine.prosrc, 'UTF8')), 'hex') = expected.hash) = 4
	    AND EXISTS (SELECT FROM pg_catalog.pg_event_trigger AS guard
	        WHERE guard.evtname = 'iori_migration_role_ceiling' AND guard.evtevent = 'ddl_command_end'
	        AND guard.evtenabled = 'A' AND guard.evttags IS NULL AND pg_catalog.pg_get_userbyid(guard.evtowner) = 'postgres'
	        AND guard.evtfoid = pg_catalog.to_regprocedure('iori_migration.enforce_role_ceiling()')::oid)
	FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid()`
	var ok bool
	err := conn.QueryRow(ctx, query, CNPGMigrationBrokerRole, "/"+leaf.Subject.String(), leaf.SerialNumber.String(),
		bodies[0], bodies[1], bodies[2], bodies[3]).Scan(&ok)
	if err != nil || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	if !ok {
		return dborderowner.ErrDenied
	}
	return nil
}
