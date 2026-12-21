// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestKanameModelReaderIdentity(t *testing.T) {
	key := kindPKITestKey(t)
	ca := kindPKITestCA(t, "reader CA", 1, 0, time.Now(), 24*time.Hour, key, nil, key)
	dir := t.TempDir()
	roots := []byte(kindPKIPublicPEM(ca))
	write := func(cn string, usage x509.ExtKeyUsage) {
		t.Helper()
		leafKey := kindPKITestKey(t)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Minute),
			NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		private, err := x509.MarshalPKCS8PrivateKey(leafKey)
		if err != nil {
			t.Fatal(err)
		}
		for path, block := range map[string]pem.Block{"tls.crt": {Type: "CERTIFICATE", Bytes: der}, "tls.key": {Type: "PRIVATE KEY", Bytes: private}} {
			if err := os.WriteFile(filepath.Join(dir, path), pem.EncodeToMemory(&block), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	write(kanameModelLogin, x509.ExtKeyUsageClientAuth)
	cfg, err := kanameReaderConfig(roots, dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != kanameModelHost || cfg.Port != 5432 || cfg.Database != "kaname" || cfg.User != kanameModelLogin || cfg.Password != "" ||
		cfg.TLSConfig == nil || cfg.TLSConfig.ServerName != kanameModelHost || cfg.TLSConfig.MinVersion < tls.VersionTLS12 ||
		cfg.TLSConfig.InsecureSkipVerify || len(cfg.Fallbacks) > 0 || len(cfg.TLSConfig.Certificates) != 1 {
		t.Fatal("unexpected reader transport")
	}
	if _, err := kanameReaderConfig([]byte("invalid"), dir); err == nil {
		t.Fatal("invalid CA accepted")
	}
	write("kaname_migrator", x509.ExtKeyUsageClientAuth)
	if _, err := kanameReaderConfig(roots, dir); err == nil {
		t.Fatal("migrator login accepted")
	}
	write(kanameModelLogin, x509.ExtKeyUsageServerAuth)
	if _, err := kanameReaderConfig(roots, dir); err == nil {
		t.Fatal("server certificate accepted")
	}
	write(kanameModelLogin, x509.ExtKeyUsageClientAuth)
	if err := os.Chmod(filepath.Join(dir, "tls.key"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := kanameReaderConfig(roots, dir); err == nil {
		t.Fatal("world-readable private key accepted")
	}
	if err := os.Chmod(filepath.Join(dir, "tls.key"), 0440); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PGHOST", "other.test")
	if _, err := kanameReaderConfig(roots, dir); err == nil {
		t.Fatal("ambient environment override accepted")
	}
}

// The native migration fixture runs this against disposable, loopback-only
// PostgreSQL before Goose, after Goose, after FULL publication and withdrawal.
// It generates test-only certs with the same client CN and server SAN.
func TestKanameModelReaderNative(t *testing.T) {
	dir := os.Getenv("IORI_TEST_KANAME_READER_DIR")
	if dir == "" {
		t.Skip("requires the local Kaname PostgreSQL reader fixture")
	}
	port, err := strconv.ParseUint(os.Getenv("IORI_TEST_KANAME_READER_PORT"), 10, 16)
	if err != nil || port < 1024 {
		t.Fatal("fixture requires a local unprivileged port")
	}
	anchor, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := kanameReaderConfig(anchor, dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Host, cfg.Port = "127.0.0.1", uint16(port)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	view, err := observeKanameModelDatabase(ctx, cfg)
	if os.Getenv("IORI_TEST_KANAME_REFUSED") == "1" {
		if err == nil || view.SystemIdentifier != "" || view.DatabaseOID != "" || len(view.Receipt) != 0 {
			t.Fatal("unsafe PostgreSQL profile returned an identity or receipt")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if view.SystemIdentifier != os.Getenv("IORI_TEST_KANAME_SYSTEM_ID") || view.DatabaseOID != os.Getenv("IORI_TEST_KANAME_DATABASE_OID") {
		t.Fatal("unexpected CNPG identity")
	}
	if os.Getenv("IORI_TEST_KANAME_SEALED") == "" {
		if len(view.Receipt) > 0 {
			t.Fatal("unexpected public receipt without an active FULL model")
		}
		return
	}
	raw, err := os.ReadFile(filepath.Join(dir, "native-receipt.json"))
	if err != nil {
		t.Fatal(err)
	}
	var native, pg kanameModelReceipt
	if !exactKanameModelJSON(raw, &native) || !pg.load(view.Receipt, native.Database, native.Delivery) || pg != native ||
		pg.Database.SystemIdentifier != view.SystemIdentifier || pg.Database.DatabaseOID != view.DatabaseOID {
		t.Fatal("the public PostgreSQL proof differs from the native installation receipt")
	}
}
