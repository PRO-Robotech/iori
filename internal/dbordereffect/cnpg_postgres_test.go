// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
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

func TestCNPGPostgresPinsLeafOnPhysicalTLS(t *testing.T) {
	const host = "db-rw.database.svc"
	const dsn = "postgresql://runtime:fixture-password@" + host + ":5432/app?connect_timeout=5&sslmode=verify-full"
	_, root, rootKey := testMaterialRoot(t, time.Now().Add(time.Hour))
	roots := x509.NewCertPool()
	roots.AddCert(root)
	pinned, _, leaf := testMaterialLeaf(t, root, rootKey, host, time.Now().Add(time.Hour))
	different, _, _ := testMaterialLeaf(t, root, rootKey, host, time.Now().Add(time.Hour))
	wrongHost, _, wrongLeaf := testMaterialLeaf(t, root, rootKey, "other-rw.database.svc", time.Now().Add(time.Hour))
	_, untrustedRoot, untrustedRootKey := testMaterialRoot(t, time.Now().Add(time.Hour))
	untrusted, _, untrustedLeaf := testMaterialLeaf(t, untrustedRoot, untrustedRootKey, host, time.Now().Add(time.Hour))
	for _, tc := range []struct {
		name   string
		server tls.Certificate
		pin    *x509.Certificate
		accept bool
	}{
		{"exact chain, DNS and leaf", pinned, leaf, true},
		{"different leaf signed by the same root for the same DNS", different, leaf, false},
		{"wrong DNS with the expected leaf", wrongHost, wrongLeaf, false},
		{"wrong root with the expected leaf", untrusted, untrustedLeaf, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe := CNPGMaterialProbe{DSN: dsn, RequireAuth: "scram-sha-256", ServerLeafDERSHA256: cnpgCertificateDigest(tc.pin),
				TLS: &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12}}
			config, err := cnpgPostgresConfig(probe)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			clientPipe, serverPipe := net.Pipe()
			defer clientPipe.Close()
			defer serverPipe.Close()
			server := tls.Server(serverPipe, &tls.Config{Certificates: []tls.Certificate{tc.server}})
			serverErr := make(chan error, 1)
			go func() { serverErr <- server.HandshakeContext(ctx) }()
			client := tls.Client(clientPipe, config.TLSConfig)
			err = client.HandshakeContext(ctx)
			if err != nil {
				_ = clientPipe.Close()
			}
			if remoteErr := <-serverErr; (err == nil) != tc.accept || (tc.accept && remoteErr != nil) {
				t.Fatalf("unexpected TLS handshake result (client: %v, server: %v)", err, remoteErr)
			}
		})
	}
}
