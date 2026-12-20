// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/x509"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

const qualificationConnectionUser = "iori_db_order_qualification"

// AssignmentDatabaseQualificationSQLConfig binds installed PostgreSQL client
// materials to the WAL-confirmed qualification login for each Environment.
// Connection uses the NOLOGIN group as a placeholder. The server permits the
// dedicated client certificate only for the generated qualification login
// prefix and group. Directory uses the existing certificate-only scope
// directory, which has no access to orders.
type AssignmentDatabaseQualificationSQLConfig struct {
	Directory        Database `json:"directory"`
	Connection       Database `json:"connection"`
	ClientCommonName string   `json:"clientCommonName"`
}

func (c AssignmentDatabaseQualificationSQLConfig) valid() bool {
	return jwsv1.ValidID(c.ClientCommonName) && c.ClientCommonName != "iori_controller" && c.ClientCommonName != "iori_proxy" &&
		c.ClientCommonName != "iori_migrate" && validMaterialPath(c.Directory.DSNFile) && validMaterialPath(c.Connection.DSNFile) &&
		c.Directory.DSNFile != c.Connection.DSNFile && validMaterialPath(c.Directory.CAFile) && validMaterialPath(c.Connection.CAFile)
}

func (c AssignmentDatabaseQualificationSQLConfig) open(ctx context.Context, registry dborderbridge.InstallationRegistry,
	scope dborderowner.Scope, wal store.WALAuthority,
) (*pgxpool.Config, dborderbridge.InstallationScopeBinding, error) {
	var empty dborderbridge.InstallationScopeBinding
	directory, err := c.Directory.Load()
	if err != nil {
		return nil, empty, dborderowner.ErrUnavailable
	}
	base, err := c.Connection.Load()
	if err != nil {
		return nil, empty, dborderowner.ErrUnavailable
	}
	leaf := qualificationConnectionLeaf(base, qualificationConnectionUser)
	directoryLeaf := qualificationConnectionLeaf(directory, "iori_db_order_scope_directory")
	if leaf == nil || directoryLeaf == nil || leaf.Subject.CommonName != c.ClientCommonName ||
		leaf.Subject.CommonName == directoryLeaf.Subject.CommonName || bytes.Equal(leaf.RawSubjectPublicKeyInfo, directoryLeaf.RawSubjectPublicKeyInfo) {
		return nil, empty, dborderowner.ErrDenied
	}
	binding, login, err := registry.ResolveQualificationLogin(ctx, scope, directory, wal)
	if err != nil {
		return nil, empty, err
	}
	return pinQualificationLogin(base, login), binding, nil
}

// Reject settings that can silently select a different user, server or
// authentication mode. Load has already checked the explicit CA and hostname.
func qualificationConnectionLeaf(config *pgxpool.Config, user string) *x509.Certificate {
	if config == nil || config.ConnConfig == nil {
		return nil
	}
	conn := config.ConnConfig
	tls := conn.TLSConfig
	if conn.Database != "iori" || conn.User != user || conn.Password != "" || conn.Host == "" || len(conn.Fallbacks) != 0 ||
		tls == nil || tls.RootCAs == nil || tls.InsecureSkipVerify || tls.ServerName != conn.Host ||
		len(tls.Certificates) != 1 || len(tls.Certificates[0].Certificate) == 0 || tls.Certificates[0].PrivateKey == nil {
		return nil
	}
	leaf, err := x509.ParseCertificate(tls.Certificates[0].Certificate[0])
	if err != nil || leaf.IsCA {
		return nil
	}
	return leaf
}

func pinQualificationLogin(config *pgxpool.Config, login dborderowner.ScopeLogin) *pgxpool.Config {
	scoped := config.Copy()
	scoped.ConnConfig.User = login.Name
	scoped.MinConns, scoped.MinIdleConns, scoped.MaxConns = 0, 0, 1
	previous := scoped.AfterConnect
	scoped.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if previous != nil {
			if err := previous(ctx, conn); err != nil {
				return err
			}
		}
		const query = `SELECT current_user = session_user AND session_user = $1::name
			AND NOT pg_catalog.pg_is_in_recovery()
			AND EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = session_user AND oid = $2::oid AND rolcanlogin)
			AND EXISTS (SELECT FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid() AND ssl AND client_dn IS NOT NULL)`
		var allowed bool
		if err := conn.QueryRow(ctx, query, login.Name, login.OID).Scan(&allowed); err != nil || !allowed {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	return scoped
}
