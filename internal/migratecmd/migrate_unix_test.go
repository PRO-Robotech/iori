//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package migratecmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadMigrationDatabaseUsesProjectedVerifiedTLS(t *testing.T) {
	const credential = "fixture-migration-password"
	const verified = "postgres://migrator:" + credential + "@db.test,standby.test/iori?sslmode=verify-full"
	const generation = "..2026_12_04_05_00_00.123456789"
	mount := migrationFixtureDirectory(t)
	payload := filepath.Join(mount, generation)
	if err := os.Mkdir(payload, 0755); err != nil {
		t.Fatal(err)
	}
	dsn := migrationFixtureFile(t, payload, "dsn", []byte(verified+"\r\n"), 0400)
	migrationFixtureFile(t, payload, "ca.pem", migrationFixtureCA(t), 0644)
	for name, target := range map[string]string{"..data": generation, "dsn": "..data/dsn", "ca.pem": "..data/ca.pem"} {
		if err := os.Symlink(target, filepath.Join(mount, name)); err != nil {
			t.Fatal(err)
		}
	}
	caPath := filepath.Join(mount, "ca.pem")
	dsnPath := filepath.Join(mount, "dsn")
	config, err := loadMigrationDatabase(dsnPath, caPath)
	if err != nil {
		t.Fatal(err)
	}
	verifyTLS := func(config *tls.Config, host string) bool {
		return config != nil && config.ServerName == host && config.RootCAs != nil &&
			!config.InsecureSkipVerify && config.MinVersion == tls.VersionTLS12
	}
	if !verifyTLS(config.ConnConfig.TLSConfig, "db.test") || len(config.ConnConfig.Fallbacks) != 1 ||
		!verifyTLS(config.ConnConfig.Fallbacks[0].TLSConfig, "standby.test") ||
		!config.ConnConfig.Fallbacks[0].TLSConfig.RootCAs.Equal(config.ConnConfig.TLSConfig.RootCAs) {
		t.Fatal("migration primary and fallback did not retain hostname verification and the installed CA")
	}

	for _, test := range []struct {
		name, content, reason string
		mode                  os.FileMode
	}{
		{"unencrypted", strings.Replace(verified, "verify-full", "disable", 1), "hostname-verified TLS", 0400},
		{"downgrade", strings.Replace(verified, "verify-full", "prefer", 1), "hostname-verified TLS", 0400},
		{"no hostname check", strings.Replace(verified, "verify-full", "verify-ca", 1), "hostname-verified TLS", 0400},
		{"unix fallback", "host=db.test,/tmp user=migrator password=" + credential + " dbname=iori sslmode=verify-full", "hostname-verified TLS", 0400},
		{"world readable DSN", verified, "trusted database DSN", 0644},
		{"group writable DSN", verified, "trusted database DSN", 0660},
		{"multiline DSN", verified + "\npassword=" + credential, "one nonempty UTF-8 DSN", 0400},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := os.Chmod(dsn, 0600); err != nil {
				t.Fatal(err)
			}
			migrationFixtureFile(t, payload, "dsn", []byte(test.content), test.mode)
			if _, err := loadMigrationDatabase(dsnPath, caPath); err == nil || !strings.Contains(err.Error(), test.reason) ||
				strings.Contains(err.Error(), credential) || strings.Contains(err.Error(), mount) {
				t.Fatalf("unexpected migration profile result: %v", err)
			}
		})
	}
}

func TestLoadMigrationDatabaseWithoutCAIsSocketOnly(t *testing.T) {
	directory := migrationFixtureDirectory(t)
	socket := migrationFixtureFile(t, directory, "local", []byte("host=/tmp/fixture user=fixture dbname=postgres\n"), 0644)
	config, err := loadMigrationDatabase(socket, "")
	if err != nil || config.ConnConfig.Host != "/tmp/fixture" || config.ConnConfig.TLSConfig != nil {
		t.Fatalf("local socket profile was refused: %v", err)
	}
	for _, hosts := range []string{"db.test", "/tmp/fixture,db.test"} {
		path := migrationFixtureFile(t, directory, "network", []byte("host="+hosts+" user=fixture dbname=postgres sslmode=verify-full"), 0644)
		if _, err := loadMigrationDatabase(path, ""); err == nil || err.Error() != "TCP PostgreSQL migration requires --ca-file" {
			t.Fatalf("network profile without a CA returned %v", err)
		}
	}
}

func migrationFixtureDirectory(t *testing.T) string {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return directory
}

func migrationFixtureFile(t *testing.T, directory, name string, data []byte, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func migrationFixtureCA(t *testing.T) []byte {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
