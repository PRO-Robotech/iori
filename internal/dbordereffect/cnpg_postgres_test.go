// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCNPGPostgresPinsRoutingAndSCRAM(t *testing.T) {
	t.Setenv("PGHOST", "unrelated.example")
	t.Setenv("PGPASSWORD", "wrong-password")
	t.Setenv("PGOPTIONS", "-c search_path=other")
	t.Setenv("PGREQUIREAUTH", "none")
	_, certificate, ok := publicCNPGCA(testMaterialCA(t), time.Now())
	if !ok {
		t.Fatal("fixture CA rejected")
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	const dsn = "postgresql://runtime:fixture-password@db-rw.database.svc:5432/app?connect_timeout=5&sslmode=verify-full"
	probe := CNPGMaterialProbe{DSN: dsn, RequireAuth: "scram-sha-256",
		TLS: &tls.Config{RootCAs: roots, ServerName: "db-rw.database.svc", MinVersion: tls.VersionTLS12}}
	config, err := cnpgPostgresConfig(probe)
	if err != nil || config.Host != "db-rw.database.svc" || config.Port != 5432 || config.User != "runtime" ||
		config.Database != "app" || config.Password != "fixture-password" || config.RequireAuth != "scram-sha-256" ||
		len(config.Fallbacks) != 0 || config.TLSConfig.InsecureSkipVerify || config.TLSConfig.ServerName != config.Host ||
		!config.TLSConfig.RootCAs.Equal(roots) || config.RuntimeParams["search_path"] != "pg_catalog, pg_temp" ||
		strings.Contains(config.ConnString(), "fixture-password") {
		t.Fatalf("driver config escaped the enrolled TLS and SCRAM settings: %v", err)
	}
	for _, alternate := range []string{
		strings.Replace(dsn, "db-rw.database.svc", "db-ro.database.svc", 1),
		strings.Replace(dsn, ":5432", ":5433", 1),
		strings.Replace(dsn, "verify-full", "prefer", 1),
		dsn + "&host=other.example",
	} {
		probe.DSN = alternate
		if config, err := cnpgPostgresConfig(probe); config != nil || !errors.Is(err, ErrUnresolvedCNPGMaterial) {
			t.Fatal("alternate PostgreSQL target or TLS policy accepted")
		}
	}
}
