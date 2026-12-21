// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	kanameModelHost   = "kaname-postgres-rw.prt-kaname.svc"
	kanameModelLogin  = "kaname_publication_reader"
	kanameModelClient = "/var/run/iori/kaname-model-reader"
	kanameModelDSN    = "host=" + kanameModelHost + " port=5432 dbname=kaname user=" + kanameModelLogin +
		" sslmode=verify-full sslrootcert='' sslcert='' sslkey='' passfile=/dev/null require_auth=none connect_timeout=5"
)

// Only the controller can read this projected client pair. Reload both the
// receipt-bound trust projection and the cert-manager pair on every pass.
func readKanameModelDatabase(ctx context.Context) (kanameDatabaseView, error) {
	profile, err := configuredKindPKIProfile()
	if err != nil {
		return kanameDatabaseView{}, err
	}
	anchors, err := projectedPlatformTrust(time.Now(), profile, func(name string) ([]byte, error) {
		return readProjected(filepath.Join(consumerCATrustDir, name))
	})
	if err != nil {
		return kanameDatabaseView{}, err
	}
	cfg, err := kanameReaderConfig([]byte(anchors["kaname-postgres.anchor.crt"]), kanameModelClient)
	if err != nil {
		return kanameDatabaseView{}, err
	}
	return observeKanameModelDatabase(ctx, cfg)
}

func kanameReaderConfig(anchor []byte, dir string) (*pgx.ConnConfig, error) {
	for _, entry := range os.Environ() {
		name, value, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "PG") && value != "" {
			return nil, errors.New("Kaname model reader does not accept PostgreSQL environment overrides")
		}
	}
	cfg, err := pgx.ParseConfig(kanameModelDSN)
	if err != nil || cfg.Password != "" || len(cfg.Fallbacks) != 0 {
		return nil, errors.New("invalid Kaname model reader connection profile")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(anchor) {
		return nil, errors.New("invalid Kaname PostgreSQL reader trust")
	}
	cert, err := readProjected(filepath.Join(dir, "tls.crt"))
	if err != nil {
		return nil, errors.New("Kaname model reader certificate unavailable")
	}
	keyPath := filepath.Join(dir, "tls.key")
	info, err := os.Stat(keyPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0037 != 0 {
		return nil, errors.New("Kaname model reader requires a protected private key")
	}
	key, err := readProjected(keyPath)
	if err != nil {
		return nil, errors.New("Kaname model reader key unavailable")
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil || pair.Leaf == nil || pair.Leaf.IsCA || pair.Leaf.Subject.CommonName != kanameModelLogin ||
		len(pair.Leaf.ExtKeyUsage) != 1 || pair.Leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(pair.Leaf.UnknownExtKeyUsage) != 0 {
		return nil, errors.New("invalid Kaname model reader identity")
	}
	if _, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, errors.New("Kaname model reader certificate is outside its PostgreSQL authority")
	}
	cfg.TLSConfig = &tls.Config{RootCAs: roots, ServerName: kanameModelHost, MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	return cfg, nil
}

type kanameDatabaseView struct {
	SystemIdentifier string
	DatabaseOID      string
	Receipt          []byte
}

// Read the primary identity and the optional Goose receipt in one read-only
// snapshot. The caller requires the receipt once publication has been sealed.
func observeKanameModelDatabase(ctx context.Context, cfg *pgx.ConnConfig) (kanameDatabaseView, error) {
	var view kanameDatabaseView
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return view, errors.New("Kaname model reader could not connect to the PostgreSQL primary")
	}
	defer conn.Close(ctx)
	err = pgx.BeginTxFunc(ctx, conn, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var migrated bool
		if err := tx.QueryRow(ctx, `SELECT control.system_identifier::text, db.oid::text,
			pg_catalog.to_regprocedure('public.kaname_model_installation_public_receipt()') IS NOT NULL
			FROM pg_catalog.pg_control_system() AS control
			CROSS JOIN pg_catalog.pg_database AS db
			WHERE db.datname=pg_catalog.current_database() AND db.datname='kaname'
			AND pg_catalog.pg_get_userbyid(db.datdba)='kaname_migrator'
			AND session_user='kaname_publication_reader' AND current_user=session_user
			AND pg_catalog.split_part(system_user, ':', 1)='cert'
			AND NOT pg_catalog.pg_is_in_recovery()
			AND NOT pg_catalog.has_database_privilege(db.oid,'TEMPORARY,CREATE')
			AND NOT pg_catalog.has_schema_privilege('public','CREATE')
			AND EXISTS (SELECT FROM pg_catalog.pg_stat_ssl
				WHERE pid=pg_catalog.pg_backend_pid() AND ssl AND client_dn IS NOT NULL)`).Scan(&view.SystemIdentifier, &view.DatabaseOID, &migrated); err != nil {
			return err
		}
		if !migrated {
			return nil
		}
		return tx.QueryRow(ctx, "SELECT public.kaname_model_installation_public_receipt()").Scan(&view.Receipt)
	})
	if err != nil || len(view.Receipt) > 4096 {
		return kanameDatabaseView{}, errors.New("could not confirm the Kaname model on the PostgreSQL primary")
	}
	return view, nil
}
