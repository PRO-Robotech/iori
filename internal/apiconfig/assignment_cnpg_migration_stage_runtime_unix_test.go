//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"strings"
	"testing"
)

func TestCNPGMigrationStageUsesOnlyItsPostgresReader(t *testing.T) {
	authority := newDatabaseReferenceTestAuthority(t)
	files := authority.credential(t, cnpgMigrationStageDatabaseSubject, 91, "")
	t.Setenv("PGUSER", "postgres")
	t.Setenv("PGHOST", "untrusted.example")
	t.Setenv("PGPASSWORD", "fixture-password")
	t.Setenv("PGSSLMODE", "disable")
	config, err := cnpgMigrationStageDatabase(MTLS{CertificateFile: files.CertificateFile, KeyFile: files.KeyFile, CAFile: authority.ca})
	if err != nil {
		t.Fatal(err)
	}
	connection := config.ConnConfig
	if connection.User != cnpgMigrationStageDatabaseLogin || connection.Password != "" || connection.RequireAuth != "none" ||
		connection.Host != cnpgMigrationStageDatabaseHost || connection.Port != 5432 || connection.Database != "iori" ||
		connection.TLSConfig.InsecureSkipVerify || connection.TLSConfig.MinVersion != tls.VersionTLS12 ||
		connection.TLSConfig.ServerName != cnpgMigrationStageDatabaseHost || len(connection.Fallbacks) != 0 {
		t.Fatal("the staging reader accepted ambient SQL credentials or a different destination")
	}
	client, err := connection.TLSConfig.GetClientCertificate(nil)
	if err != nil || client.Leaf.Subject.CommonName != cnpgMigrationStageDatabaseSubject {
		t.Fatalf("the staging reader did not select its certificate: %v", err)
	}
	other := authority.credential(t, "iori_proxy", 92, "")
	if _, err := cnpgMigrationStageDatabase(MTLS{CertificateFile: other.CertificateFile, KeyFile: other.KeyFile, CAFile: authority.ca}); err == nil {
		t.Fatal("the staging reader accepted the proxy SQL identity")
	}
}

func TestCNPGMigrationStageProfileRequiresSeparatePins(t *testing.T) {
	profile := assignmentCNPGMigrationStageProfile{Version: 1, InstallationID: "iori-mvp", PeerSPKISHA256: strings.Repeat("a", 64),
		OpenBaoServerSPKISHA256: strings.Repeat("b", 64), WALPeerSPKISHA256: strings.Repeat("c", 64)}
	caller, _, _, err := profile.pins()
	if err != nil || caller.URI != cnpgMigrationStageCallerURI {
		t.Fatalf("the installed pin failed to enroll the migration caller: %v", err)
	}
	for _, pin := range []string{"", strings.Repeat("0", 64), profile.PeerSPKISHA256, profile.OpenBaoServerSPKISHA256} {
		wrong := profile
		wrong.WALPeerSPKISHA256 = pin
		if _, _, _, err := wrong.pins(); err == nil {
			t.Fatal("the staging profile accepted a missing or reused WAL pin")
		}
	}
}
