//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestAssignmentRegistrarDatabaseUsesOnlyControllerCredential(t *testing.T) {
	issuer := newDatabaseReferenceTestAuthority(t)
	load := func(name string, serial int64) *pgxpool.Config {
		t.Helper()
		leaf := issuer.credential(t, name, serial, "")
		dsn := fmt.Sprintf("postgresql://iori_workload_fence@iori-postgres-rw.prt-iori.svc:5432/iori?sslmode=verify-full&sslcert=%s&sslkey=%s", leaf.CertificateFile, leaf.KeyFile)
		source := Database{CAFile: issuer.ca, DSNFile: writeFile(t, issuer.dir, name+".dsn", []byte(dsn), 0600)}
		db, err := source.Load()
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	source := load("iori_controller", 10)
	registrar, err := assignmentRegistrarDatabase(source)
	if err != nil {
		t.Fatal(err)
	}
	if registrar.ConnConfig.User != "iori_db_order_scope_registrar" || source.ConnConfig.User != "iori_workload_fence" ||
		registrar.MaxConns != 1 || registrar.ConnConfig.Host != source.ConnConfig.Host || registrar.ConnConfig.TLSConfig.InsecureSkipVerify {
		t.Fatal("unexpected registry login or mutation of the existing fence connection")
	}
	if _, err := assignmentRegistrarDatabase(load("iori_proxy", 11)); err == nil {
		t.Fatal("proxy credential accepted for registration")
	}
	for name, change := range map[string]func(*pgxpool.Config){
		"password":   func(c *pgxpool.Config) { c.ConnConfig.Password = "unexpected" },
		"wrong db":   func(c *pgxpool.Config) { c.ConnConfig.Database = "postgres" },
		"wrong user": func(c *pgxpool.Config) { c.ConnConfig.User = "iori_api" },
		"insecure":   func(c *pgxpool.Config) { c.ConnConfig.TLSConfig.InsecureSkipVerify = true },
		"no keypair": func(c *pgxpool.Config) { c.ConnConfig.TLSConfig.Certificates = nil },
		"wrong host": func(c *pgxpool.Config) { c.ConnConfig.Host = "unrelated" },
	} {
		t.Run(name, func(t *testing.T) {
			c := source.Copy()
			change(c)
			if _, err := assignmentRegistrarDatabase(c); err == nil {
				t.Fatal("accepted invalid registrar connection")
			}
		})
	}
}
