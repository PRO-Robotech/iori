//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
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

const validConfig = `{
	"version": 1,
	"installationId": "cluster-a",
	"public": {"address":"0.0.0.0:8443","certificateFile":"/certs/public.pem","keyFile":"/certs/public.key"},
	"private": {"address":"[::1]:9443","certificateFile":"/certs/private.pem","keyFile":"/certs/private.key","clientCAFile":"/certs/controller-ca.pem"},
	"ops": {"address":"127.0.0.1:8081"},
	"shutdownTimeout": "8s",
	"database": {"dsnFile":"/credentials/pg","caFile":"/certs/pg-ca.pem"},
	"preconditionKeys": {"active":"v2","files":{"v1":"/credentials/pre-v1","v2":"/credentials/pre-v2"}},
	"cursorKeys": {"active":"v1","files":{"v1":"/credentials/cursor-v1"}},
	"vaultDigestKeys": {"active":"v1","files":{"v1":"/credentials/vault-v1"}}
}`

func TestLoadStrictConfiguration(t *testing.T) {
	path := writeFile(t, protectedFixtureDir(t), "config.json", []byte(validConfig), 0644)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.InstallationID != "cluster-a" || cfg.Private.ClientCAFile != "/certs/controller-ca.pem" ||
		cfg.ShutdownTimeout.Value() != 8*time.Second || cfg.PreconditionKeys.Files[cfg.PreconditionKeys.Active] != "/credentials/pre-v2" {
		t.Fatal("configuration properties did not load")
	}

	for _, test := range []struct {
		name, from, to, failure string
	}{
		{"case variant", `"installationId"`, `"InstallationId"`, "unknown JSON property"},
		{"duplicate root", `"version": 1`, `"version": 1, "version": 1`, "duplicate JSON property"},
		{"duplicate escaped version key", `"v1":"/credentials/pre-v1"`, `"v1":"/credentials/pre-v1","v\u0031":"/credentials/pre-v1"`, "duplicate JSON property"},
		{"unrecognized nested field", `"dsnFile":`, `"private-value-marker":`, "unknown JSON property"},
		{"null address", `"127.0.0.1:8081"`, `null`, "invalid JSON type"},
		{"extra object", validConfig, validConfig + " {}", "one JSON object"},
		{"inline secret", `"/credentials/pre-v2"`, `"private-value-marker"`, "absolute path"},
		{"malformed duration", `"8s"`, `"private-value-marker"`, "positive duration"},
		{"non-canonical path", `"/credentials/pg"`, `"/tmp/../credentials/pg"`, "absolute file path"},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := strings.Replace(validConfig, test.from, test.to, 1)
			if raw == validConfig {
				t.Fatal("test did not modify the configuration")
			}
			path := writeFile(t, protectedFixtureDir(t), "config.json", []byte(raw), 0600)
			_, err := Load(path)
			if err == nil || !strings.Contains(err.Error(), test.failure) || strings.Contains(err.Error(), "private-value-marker") {
				t.Fatalf("unexpected load result: %v", err)
			}
		})
	}
}

func TestLoadDatabaseRequiresVerifiedEndpoints(t *testing.T) {
	directory := protectedFixtureDir(t)
	ca, _ := writeTLSFiles(t, directory)
	for _, test := range []struct {
		name, dsn, failure string
		fallbacks          int
	}{
		{"verified primary and fallback", "postgres://iori:private-value-marker@db.example,db2.example/iori?sslmode=verify-full\r\n", "", 1},
		{"verified keyword DSN", "user=iori password=private-value-marker host=db.example dbname=iori sslmode=verify-full", "", 0},
		{"prefer", "postgres://iori:private-value-marker@db.example/iori?sslmode=prefer", "hostname-verified TLS", 0},
		{"CA without hostname", "postgres://iori:private-value-marker@db.example/iori?sslmode=verify-ca", "hostname-verified TLS", 0},
		{"mixed socket and verified", "user=iori password=private-value-marker host=db.example,/tmp dbname=iori sslmode=verify-full", "hostname-verified TLS", 0},
		{"malformed", "user=iori password='private-value-marker", "database DSN is invalid", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := writeFile(t, protectedFixtureDir(t), "dsn", []byte(test.dsn), 0400)
			db, err := (Config{Database: Database{CAFile: ca, DSNFile: path}}).LoadDatabase()
			if test.failure != "" {
				if err == nil || !strings.Contains(err.Error(), test.failure) || strings.Contains(err.Error(), "private-value-marker") {
					t.Fatalf("unexpected database configuration result: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tlsConfig := db.ConnConfig.TLSConfig
			if tlsConfig == nil || tlsConfig.ServerName != "db.example" || tlsConfig.RootCAs == nil || tlsConfig.InsecureSkipVerify ||
				tlsConfig.MinVersion != tls.VersionTLS12 || db.ConnConfig.Password != "private-value-marker" ||
				len(db.ConnConfig.Fallbacks) != test.fallbacks {
				t.Fatal("database material was loaded incorrectly")
			}
			for _, fallback := range db.ConnConfig.Fallbacks {
				if fallback.TLSConfig.ServerName != fallback.Host || !fallback.TLSConfig.RootCAs.Equal(tlsConfig.RootCAs) {
					t.Fatal("fallback does not use pinned server trust")
				}
			}
		})
	}
}

func TestLoadTLSAndVersionedMaterial(t *testing.T) {
	directory := protectedFixtureDir(t)
	cert, key := writeTLSFiles(t, directory)
	cfg := Config{
		Public:          HTTPSListener{Address: "127.0.0.1:8443", CertificateFile: cert, KeyFile: key},
		Private:         ControllerListener{Address: "127.0.0.1:9443", CertificateFile: cert, KeyFile: key, ClientCAFile: cert},
		Ops:             OpsListener{Address: "127.0.0.1:8080"},
		ShutdownTimeout: Duration(time.Second),
	}
	server, err := cfg.LoadServer()
	if err != nil {
		t.Fatal(err)
	}
	client, err := (MTLS{CertificateFile: cert, KeyFile: key, CAFile: cert}).Load()
	if err != nil {
		t.Fatal(err)
	}
	if server.OpsAddress != cfg.Ops.Address || server.ShutdownTimeout != time.Second ||
		len(server.PublicCertificate.Certificate) != 1 || len(server.PrivateCertificate.Certificate) != 1 ||
		len(client.Certificates) != 1 || client.InsecureSkipVerify || client.MinVersion != tls.VersionTLS12 ||
		!client.RootCAs.Equal(server.ControllerRoots) {
		t.Fatal("TLS material was loaded incorrectly")
	}

	raw := append(bytes.Repeat([]byte{44}, 30), 0, '\n')
	ring := KeyRing{Active: "v1", Files: map[string]string{"v1": writeFile(t, directory, "version-1", raw, 0600)}}
	keys, err := ring.Load()
	if err != nil || !bytes.Equal(keys["v1"], raw) {
		t.Fatal("key material did not load as raw bytes")
	}
	ring.Files["v2"] = writeFile(t, directory, "version-2", raw, 0644)
	if keys, err := ring.Load(); err == nil || keys != nil {
		t.Fatal("key ring accepted a world-readable secret or returned a partial result")
	}
}

func TestKubernetesAPIProfile(t *testing.T) {
	for _, probe := range []struct {
		name string
		edit func(*Config)
		want string
	}{
		{name: "published ports"},
		{name: "separate loopback maintenance", edit: func(c *Config) {
			c.Maintenance = &MaintenanceConfig{Listen: ControllerListener{Address: "127.0.0.1:10443"}}
		}},
		{name: "swapped public and private", edit: func(c *Config) {
			c.Public.Address, c.Private.Address = c.Private.Address, c.Public.Address
		}, want: "public must listen"},
		{name: "loopback-only probes", edit: func(c *Config) {
			c.Ops.Address = "127.0.0.1:8081"
		}, want: "ops must listen"},
		{name: "network maintenance port", edit: func(c *Config) {
			c.Maintenance = &MaintenanceConfig{Listen: ControllerListener{Address: "0.0.0.0:10443"}}
		}, want: "maintenance must listen on 127.0.0.1:10443"},
		{name: "maintenance bound for the admin Pod", edit: func(c *Config) {
			c.Maintenance = &MaintenanceConfig{Listen: ControllerListener{Address: ":10443"}, PodAccess: true}
		}},
		{name: "admin Pod cannot use a different port", edit: func(c *Config) {
			c.Maintenance = &MaintenanceConfig{Listen: ControllerListener{Address: ":9443"}, PodAccess: true}
		}, want: "maintenance for the admin Pod must listen on port 10443"},
		{name: "shutdown exceeds Pod budget", edit: func(c *Config) {
			c.ShutdownTimeout = Duration(26 * time.Second)
		}, want: "shutdownTimeout must be at most 25s"},
	} {
		t.Run(probe.name, func(t *testing.T) {
			cfg := Config{
				Public:          HTTPSListener{Address: "0.0.0.0:8443"},
				Private:         ControllerListener{Address: "[::]:9443"},
				Ops:             OpsListener{Address: ":8081"},
				ShutdownTimeout: Duration(25 * time.Second),
			}
			if probe.edit != nil {
				probe.edit(&cfg)
			}
			err := cfg.validateKubernetesProfile()
			if probe.want == "" && err != nil || probe.want != "" && (err == nil || !strings.Contains(err.Error(), probe.want)) {
				t.Fatalf("Kubernetes profile returned %v, want %q", err, probe.want)
			}
		})
	}
}

func writeTLSFiles(t *testing.T, directory string) (string, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, directory, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644),
		writeFile(t, directory, "ca-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600)
}

func writeFile(t *testing.T, directory, name string, data []byte, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	// Fixtures exercise the requested mode even with a restrictive process umask.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func protectedFixtureDir(t *testing.T) string {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	physical, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return physical
}
