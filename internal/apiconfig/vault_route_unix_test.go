//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
)

func TestVaultRouteConfigurationRejectsAlternateCredentialAndDuplicateFields(t *testing.T) {
	dir := protectedFixtureDir(t)
	const valid = `{"version":1,"installationId":"fixture","timeout":"2s","callerUri":"spiffe://fixture.test/api/dispatch","vault":{"origin":"https://vault.fixture.test"}}`
	for _, test := range []struct {
		name    string
		raw     string
		allowed bool
	}{
		{"strict", valid, true},
		{"OpenBao inline", strings.Replace(valid, `"origin":`, `"openBao":{"authMount":"jwt-iori","role":"iori-readwrite"},"origin":`, 1), true},
		{"OpenBao login alias", strings.Replace(valid, `"origin":`, `"openBao":{"authMount":"../jwt","role":"iori-readwrite"},"origin":`, 1), false},
		{"OpenBao login token", strings.Replace(valid, `"origin":`, `"openBao":{"authMount":"jwt","role":"iori-readwrite","tokenFile":"/tmp/token"},"origin":`, 1), false},
		{"bootstrap Vault token", strings.Replace(valid, `"origin":`, `"tokenFile":"/private/token","origin":`, 1), false},
		{"duplicate timeout", strings.Replace(valid, `"timeout":"2s"`, `"timeout":"2s","timeout":"2s"`, 1), false},
		{"unbounded timeout", strings.Replace(valid, "2s", "30s", 1), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := writeFile(t, dir, "vault-route.json", []byte(test.raw), 0600)
			_, err := loadVaultRouteConfiguration(t.Context(), path)
			if (err == nil) != test.allowed {
				t.Fatalf("configuration admitted = %t, want %t", err == nil, test.allowed)
			}
		})
	}
}

func TestVaultRouteAwaitsProjectedCLIClientIDs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mount := protectedFixtureDir(t)
		initial := filepath.Join(mount, testGeneration)
		if err := os.Mkdir(initial, 0755); err != nil {
			t.Fatal(err)
		}
		files := CLIClientBindingFiles{
			PrimaryClientIDFile: filepath.Join(mount, "primary-client-id"),
			VaultClientIDFile:   filepath.Join(mount, "vault-client-id"),
		}
		raw, err := json.Marshal(map[string]any{
			"version": 1, "installationId": "fixture", "timeout": "2s",
			"callerUri": "spiffe://fixture.test/api/dispatch",
			"proof":     map[string]any{"cliClientBindingFiles": files},
		})
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, initial, "config.json", raw, 0644)
		data := filepath.Join(mount, "..data")
		link(t, testGeneration, data)
		path := filepath.Join(mount, "config.json")
		link(t, "..data/config.json", path)
		type outcome struct {
			config vaultRouteConfiguration
			err    error
		}
		done := make(chan outcome, 1)
		go func() {
			cfg, err := loadVaultRouteConfiguration(t.Context(), path)
			done <- outcome{config: cfg, err: err}
		}()
		synctest.Wait()
		select {
		case early := <-done:
			t.Fatalf("route did not wait for the absent projected IDs: %v", early.err)
		default:
		}
		const next = "..2026_12_04_04_05_07.139125793"
		const primary = "oic-00000000000000000"
		const vault = "oic-00000000000000001"
		generation := filepath.Join(mount, next)
		if err := os.Mkdir(generation, 0755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, generation, "config.json", raw, 0644)
		writeFile(t, generation, "primary-client-id", []byte(primary), 0440)
		writeFile(t, generation, "vault-client-id", []byte(vault), 0440)
		pending := filepath.Join(mount, "..data_tmp")
		link(t, next, pending)
		if err := os.Rename(pending, data); err != nil {
			t.Fatal(err)
		}
		link(t, "..data/primary-client-id", files.PrimaryClientIDFile)
		link(t, "..data/vault-client-id", files.VaultClientIDFile)
		finished := <-done
		if finished.err != nil || finished.config.Kaname.PortalClientID != vault ||
			finished.config.Proof.ClientBindings[primary] != vault {
			t.Fatalf("route did not bind the projected OAuth clients: %v", finished.err)
		}
	})
}

func TestProjectedCLIClientIDWaitRejectsUntrustedMaterial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mount := protectedFixtureDir(t)
		generation := filepath.Join(mount, testGeneration)
		if err := os.Mkdir(generation, 0755); err != nil {
			t.Fatal(err)
		}
		link(t, testGeneration, filepath.Join(mount, "..data"))
		writeFile(t, generation, "malformed", []byte("oic-00000000000000000\n"), 0440)
		link(t, "..data/malformed", filepath.Join(mount, "malformed"))
		link(t, "..data/dangling", filepath.Join(mount, "dangling"))
		valid := writeFile(t, generation, "another-client", []byte("oic-00000000000000000"), 0440)
		link(t, valid, filepath.Join(mount, "foreign-link"))
		for _, name := range []string{"malformed", "dangling", "foreign-link"} {
			start := time.Now()
			_, err := awaitProjectedCLIClientID(t.Context(), mount, filepath.Join(mount, name))
			if err == nil || time.Since(start) != 0 {
				t.Fatalf("unexpected wait or acceptance for %s: %v", name, err)
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := awaitProjectedCLIClientID(ctx, mount, filepath.Join(mount, "missing")); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("missing projection did not honor startup deadline: %v", err)
		}
		ctx, stop := context.WithCancel(t.Context())
		stop()
		if _, err := awaitProjectedCLIClientID(ctx, mount, filepath.Join(mount, "missing")); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled startup kept waiting for projection: %v", err)
		}
	})
}

func TestVaultRouteStartupPinsTransportAndProofTrust(t *testing.T) {
	dir := protectedFixtureDir(t)
	cert, key := writeInstallationCertificate(t, dir)
	proofKey := vaultRouteTestPublicKey(0x21)
	projectionKey := vaultRouteTestPublicKey(0x22)
	cfg := vaultRouteConfiguration{
		InstallationID: "fixture", CallerURI: "spiffe://fixture.test/api/dispatch", Timeout: Duration(2 * time.Second),
		Listen:       ControllerListener{Address: ":8443", CertificateFile: cert, KeyFile: key, ClientCAFile: cert},
		KanameIssuer: "https://kaname.fixture.test",
		Kaname:       KanameAdmission{Audience: "vault:fixture", PortalClientID: "vault-client"},
		Vault: vaultRouteUpstream{Origin: "https://vault.fixture.test", Namespace: "fixture/iori", KVMount: "kv-iori",
			CAFile: cert, ProfileDigest: "sha256:" + strings.Repeat("a", 64)},
		Proof: vaultRouteProof{
			Audience: "iori:protected-route", Key: VaultRoleKey{Issuer: "fixture-api", KeyID: "proof-1", PublicKey: proofKey},
			ClientBindings: map[string]string{"public-client": "vault-client"}, BodyKeyID: "body-1",
			BodyKeyFile: writeFile(t, dir, "vault-route.body", bytes.Repeat([]byte{0x23}, 32), 0600),
		},
		Projection: vaultRouteProjection{
			Audience: "iori:applied-projection", Key: VaultRoleKey{Issuer: "fixture-projection", KeyID: "projection-1", PublicKey: projectionKey},
		},
	}
	server, err := cfg.listener()
	if err != nil || server.TLSConfig.MinVersion != tls.VersionTLS13 ||
		server.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert || server.TLSConfig.ClientCAs == nil ||
		server.TLSConfig.VerifyConnection(tls.ConnectionState{}) == nil ||
		!server.Protocols.HTTP1() || server.Protocols.HTTP2() || server.Protocols.UnencryptedHTTP2() ||
		server.MaxHeaderBytes < vaultpath.MaxTokenBytes+vaultpath.MaxProofBytes || server.ReadTimeout != cfg.Timeout.Value() {
		t.Fatalf("unexpected protected Vault listener: %v", err)
	}
	route, verifier, projection, err := cfg.proofTrust()
	expect := vaultkv.Endpoint{Origin: cfg.Vault.Origin, Namespace: cfg.Vault.Namespace,
		KVMount: cfg.Vault.KVMount, AuthMode: vaultkv.AuthProtectedOAuth}
	if err != nil || route.OpenBao != nil || route.RootCAs == nil || route.Endpoint != expect || verifier.Endpoint() != expect ||
		projection.Issuer != cfg.Projection.Key.Issuer {
		t.Fatalf("Vault route proof trust did not preserve the exact approved endpoint: %v", err)
	}
	login := vaultpath.OpenBaoInline{AuthMount: "jwt-iori", Role: "iori-readwrite"}
	cfg.Vault.OpenBao = &vaultRouteOpenBao{
		AuthMount: login.AuthMount, Role: login.Role,
		RevisionDigest: "sha256:" + strings.Repeat("b", 64),
	}
	cfg.Vault.ProfileDigest = vaultkv.OpenBaoProfileDigest(expect, cfg.Vault.OpenBao.AuthMount,
		cfg.Vault.OpenBao.Role, cfg.Vault.OpenBao.RevisionDigest)
	route, verifier, _, err = cfg.proofTrust()
	if err != nil || route.OpenBao == nil || *route.OpenBao != login || verifier.Endpoint() != expect {
		t.Fatalf("OpenBao did not retain the protected route and fixed login: %v", err)
	}
	cfg.Vault.OpenBao.Role = "other-role"
	if _, _, _, err := cfg.proofTrust(); err == nil {
		t.Fatal("Vault route accepted a different OpenBao role under the same profile digest")
	}
	cfg.Vault.OpenBao.Role = "iori-readwrite"
	cfg.Projection.Key.PublicKey = proofKey
	if _, _, _, err := cfg.proofTrust(); err == nil {
		t.Fatal("Vault route accepted a shared key for operation and projection evidence")
	}
}

func vaultRouteTestPublicKey(part byte) string {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{part}, ed25519.SeedSize))
	return base64.RawURLEncoding.EncodeToString(private.Public().(ed25519.PublicKey))
}

func TestVaultRouteRejectsReusingTLSIdentity(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	listener := effectTestCertificate(t, dir, ca, key, "guard",
		"spiffe://fixture.test/vault/route", x509.ExtKeyUsageServerAuth, 11)
	client := effectTestCertificate(t, dir, ca, key, "projection",
		"spiffe://fixture.test/vault/projection", x509.ExtKeyUsageClientAuth, 12)
	listenerPair, err := loadKeyPair(listener.CertificateFile, listener.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	clientPair, err := loadKeyPair(client.CertificateFile, client.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	peers := []string{"spiffe://fixture.test/api/dispatch", "spiffe://fixture.test/owners/projection", "spiffe://fixture.test/owners/wal"}
	identities := []vaultRouteIdentity{
		{&listenerPair, x509.ExtKeyUsageServerAuth}, {&clientPair, x509.ExtKeyUsageClientAuth},
	}
	if err := separateVaultRouteIdentities(peers, identities); err != nil {
		t.Fatal(err)
	}
	if err := separateVaultRouteIdentities(peers, append(identities, identities[1])); err == nil {
		t.Fatal("Vault route accepted one client identity in two authority profiles")
	}
	if err := separateVaultRouteIdentities(append(peers, clientPair.Leaf.URIs[0].String()), identities); err == nil {
		t.Fatal("Vault route accepted one identity as both caller and outbound client")
	}
}
