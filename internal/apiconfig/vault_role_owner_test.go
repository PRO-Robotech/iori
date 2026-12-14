//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVaultRoleOwnerLoadsProtectedMetadataProfile(t *testing.T) {
	dir := protectedFixtureDir(t)
	cert, key := writeInstallationCertificate(t, dir)
	seed := writeFile(t, dir, "role.seed", bytes.Repeat([]byte{0x42}, ed25519.SeedSize), 0600)
	credential := writeFile(t, dir, "role-reader.token", []byte("hvs.synthetic-role-reader\n"), 0600)
	const profileDigest = "sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	config := map[string]any{
		"version": 1, "listen": ControllerListener{Address: ":8443", CertificateFile: cert, KeyFile: key, ClientCAFile: cert},
		"installationId": "fixture", "callerUri": "spiffe://example.test/iori/role-reader", "exchangeCaller": "spiffe://example.test/iori",
		"exchangeAudience": "kaname:vault-exchange", "timeout": "1s",
		"projects":   []map[string]string{{"accountId": "fixture-account", "projectId": "fixture-project"}},
		"signingKey": VaultMetadataKey{Issuer: "fixture-role-owner", KeyID: "role-1", SeedFile: seed},
		"vault": vaultRoleOwnerUpstream{
			Origin: "https://vault.fixture.test", JWTMount: "jwt-iori", KVMount: "kv-iori", CAFile: cert,
			ReadTokenFile: credential, ProfileDigest: profileDigest, Audience: "vault:login", TokenTTL: 5, TokenExplicitMaxTTL: 5,
		},
	}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	server, closeOwner, err := OpenVaultRoleOwner(writeFile(t, dir, "role-owner.json", raw, 0600))
	if err != nil {
		t.Fatal(err)
	}
	defer closeOwner()
	if server.Handler == nil || server.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert || server.TLSConfig.ClientCAs == nil {
		t.Fatal("role proof owner is missing the authenticated HTTPS listener")
	}
	reply := httptest.NewRecorder()
	server.Handler.ServeHTTP(reply, httptest.NewRequest(http.MethodPost, "https://owner.test/v1/read-back-role", nil))
	if reply.Code != http.StatusForbidden {
		t.Fatal("role proof endpoint accepted an unauthenticated request")
	}
	unsafe := writeFile(t, dir, "unsafe-token", []byte("hvs.exposed-role-reader"), 0644)
	for _, paths := range [][2]string{{seed, writeFile(t, dir, "unsafe-seed", bytes.Repeat([]byte{0x42}, ed25519.SeedSize), 0644)}, {credential, unsafe}} {
		modified := []byte(strings.Replace(string(raw), paths[0], paths[1], 1))
		if _, _, err := OpenVaultRoleOwner(writeFile(t, dir, "unsafe.json", modified, 0600)); err == nil {
			t.Fatal("role proof owner loaded material from a publicly readable file")
		}
	}
}
