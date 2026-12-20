//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/x509"
	"errors"
	"fmt"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestAssignmentDatabasePublicationActivationSeparatesSQLIdentities(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	identity := func(name string, serial int64) MTLS {
		return effectTestCertificate(t, dir, ca, key, name, "spiffe://installed.test/"+name, x509.ExtKeyUsageClientAuth, serial)
	}
	manager, reader, writer := identity("manager", 2), identity("reader", 3), identity("writer", 4)
	dsn := func(name, login string, client MTLS) Database {
		data := fmt.Sprintf("postgresql://%s@iori-postgres-rw.prt-iori.svc:5432/iori?sslmode=verify-full&sslcert=%s&sslkey=%s",
			login, client.CertificateFile, client.KeyFile)
		return Database{DSNFile: writeFile(t, dir, name+".dsn", []byte(data), 0400), CAFile: ca}
	}
	input := AssignmentDatabasePublicationActivation{
		ManagerDatabase:  dsn("manager", databasePublicationManagerLogin, manager),
		MetadataDatabase: dsn("reader", "iori_db_order_reader", reader), Signer: "iori_db_order_lease",
	}
	loaded, err := input.load()
	if err != nil || loaded.manager.AfterConnect == nil || loaded.manager.MaxConns != 1 || loaded.metadata.MaxConns != 1 {
		t.Fatalf("invalid installed publication connections: %v", err)
	}
	otherCA, _ := writeTLSFiles(t, protectedFixtureDir(t))
	for name, mutate := range map[string]func(*AssignmentDatabasePublicationActivation){
		"signer":    func(c *AssignmentDatabasePublicationActivation) { c.Signer = "other" },
		"authority": func(c *AssignmentDatabasePublicationActivation) { c.MetadataDatabase.CAFile = otherCA },
		"manager":   func(c *AssignmentDatabasePublicationActivation) { c.ManagerDatabase = c.MetadataDatabase },
		"reader":    func(c *AssignmentDatabasePublicationActivation) { c.MetadataDatabase = dsn("other", "other", reader) },
		"same key": func(c *AssignmentDatabasePublicationActivation) {
			c.MetadataDatabase = dsn("same", "iori_db_order_reader", manager)
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := input
			mutate(&changed)
			if _, err := changed.load(); !errors.Is(err, dborderowner.ErrInvalid) {
				t.Fatalf("unexpected publication load result: %v", err)
			}
		})
	}
	s, _, _ := newDirectorySnapshot(t)
	w, r, err := dborderowner.ScopeProviderLoginNames(s.scope, 2)
	if err != nil {
		t.Fatal(err)
	}
	pair := dborderowner.ScopeEnrollment{Scope: s.scope, Generation: 2,
		Writer: dborderowner.ScopeLogin{Name: w, OID: 50}, Reader: dborderowner.ScopeLogin{Name: r, OID: 51}}
	config := dborderbridge.NativeOwnerConfig{Registry: dborderowner.Config{Scope: s.scope}}
	config.Database, err = dsn("writer", w, writer).Load()
	if err != nil {
		t.Fatal(err)
	}
	if activate, err := loaded.bind(config, pair); err != nil || activate == nil || loaded.metadata.ConnConfig.User != "iori_db_order_reader" {
		t.Fatalf("failed to bind scoped publication reader without mutating profile: %v", err)
	}
	bad := pair
	bad.Writer.OID = bad.Reader.OID
	if _, err := loaded.bind(config, bad); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("aliased scope OIDs: %v", err)
	}
	for name, client := range map[string]MTLS{"manager": manager, "reader": reader} {
		config.Database, err = dsn("alias-"+name, w, client).Load()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := loaded.bind(config, pair); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("writer reused %s key: %v", name, err)
		}
	}
}
