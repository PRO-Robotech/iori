// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestOpenBaoCertificateAuthKeepsRolesSeparateAcrossRefresh(t *testing.T) {
	const namespace = "iori/security"
	roles := [2]OpenBaoCertificateRole{
		{Role: "metadata", Policy: "projection-metadata", EntityID: metadataFixtureDirect, Certificate: openBaoProjectionTestLeaf(t, "metadata-leaf", 1)},
		{Role: "profile", Policy: "projection-profile", EntityID: metadataFixtureParent, Certificate: openBaoProjectionTestLeaf(t, "profile-leaf", 2)},
	}
	var replies map[string]map[string]any
	var loginCounts [2]atomic.Int32
	var policy string
	var denyWrite atomic.Bool
	var writes atomic.Int32
	ready := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-ready
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-Vault-Namespace") != namespace {
			t.Error("unscoped OpenBao request")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path == "/v1/auth/iori-projection-cert/login" {
			var input map[string]string
			if r.Method != http.MethodPost || r.URL.RawQuery != "" || len(r.TLS.PeerCertificates) != 1 ||
				r.Header.Get("X-Vault-Token") != "" || r.Header.Get("X-Vault-No-Request-Forwarding") != "true" ||
				json.NewDecoder(r.Body).Decode(&input) != nil || len(input) != 1 {
				t.Error("invalid certificate login request")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			for i, role := range roles {
				if input["name"] == role.Role && bytes.Equal(r.TLS.PeerCertificates[0].Raw, role.Certificate.Certificate[0]) {
					token := openBaoProjectionTestToken(role.Role, loginCounts[i].Add(1))
					auth := openBaoProjectionTestAuth(role.Role, role.Policy, role.EntityID, role.Certificate.Leaf.Subject.CommonName)
					auth["client_token"] = token
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(openBaoProjectionTestLogin(auth))
					return
				}
			}
			t.Error("certificate supplied to a different role")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		purpose := vaultMetadataAccess
		if r.URL.Path == openBaoFixtureMount || r.URL.Path == openBaoFixtureConfig || r.URL.Path == openBaoFixtureRole {
			purpose = vaultProfileRead
		}
		token := openBaoProjectionTestToken(roles[purpose].Role, loginCounts[purpose].Load())
		if r.Header.Get("X-Vault-Token") != token || len(r.TLS.PeerCertificates) != 0 {
			t.Error("metadata request used the wrong lease or attached a login certificate")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == vaultACLPolicyPath+policy {
			writes.Add(1)
			var payload struct {
				Policy      string `json:"policy"`
				CAS         int    `json:"cas"`
				CASRequired bool   `json:"cas_required"`
			}
			if json.NewDecoder(r.Body).Decode(&payload) != nil || payload.Policy != metadataFixturePolicy ||
				payload.CAS != 1 || !payload.CASRequired {
				t.Error("managed ACL write lacked exact native CAS")
			}
			if denyWrite.Load() {
				w.WriteHeader(http.StatusForbidden)
			} else {
				w.WriteHeader(http.StatusNoContent)
			}
			return
		}
		if data := replies[r.URL.Path]; data != nil && r.Method == http.MethodGet {
			writeMetadataFixture(w, data)
			return
		}
		t.Errorf("unexpected OpenBao request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	server.StartTLS()
	t.Cleanup(server.Close)
	config, policyName, data := openBaoMetadataFixtureData(t, server, namespace, "user:alice")
	policy, replies = policyName, data
	replies[vaultACLPolicyPath+policy] = map[string]any{
		"name": policy, "policy": metadataFixturePolicy, "version": 1, "cas_required": false,
	}
	config.CertificateAuth = &OpenBaoCertificateAuth{
		AuthMount: "iori-projection-cert", ServerSPKISHA256: sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo),
		Metadata: roles[vaultMetadataAccess], ProfileRead: roles[vaultProfileRead],
	}
	close(ready)

	mixed := config
	mixed.Token = "legacy-token"
	if client, err := NewVaultMetadataClient(mixed); client != nil || !errors.Is(err, errVaultMetadataConfig) {
		t.Fatal("accepted both certificate auth and a legacy token")
	}
	shared := *config.CertificateAuth
	shared.ProfileRead.Certificate = shared.Metadata.Certificate
	mixed = config
	mixed.CertificateAuth = &shared
	if client, err := NewVaultMetadataClient(mixed); client != nil || !errors.Is(err, errVaultMetadataConfig) {
		t.Fatal("accepted the same certificate in both roles")
	}
	wrongPin := *config.CertificateAuth
	wrongPin.ServerSPKISHA256[0] ^= 1
	mixed.CertificateAuth = &wrongPin
	untrusted, err := NewVaultMetadataClient(mixed)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(untrusted.Close)
	if err := untrusted.VerifyProfile(t.Context()); !errors.Is(err, errVaultMetadataIO) || loginCounts[vaultProfileRead].Load() != 0 {
		t.Fatal("certificate login reached a server with the wrong SPKI")
	}

	config.CertificateSessions = new(OpenBaoCertificateSessions)
	client, err := NewVaultMetadataClient(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	if err := client.VerifyProfile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, found, err := client.ReadSubject(t.Context(), "user:alice"); !found || err != nil {
		t.Fatalf("subject read returned %t, %v", found, err)
	}
	if err := client.VerifyProfile(t.Context()); err != nil {
		t.Fatal(err)
	}
	// A new, separately scoped reader still observes the profile and ACL.
	next, err := NewVaultMetadataClient(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(next.Close)
	clientCredentials := client.credentials.(*openBaoMetadataCredentials)
	nextCredentials := next.credentials.(*openBaoMetadataCredentials)
	if nextCredentials.openBaoLeases != clientCredentials.openBaoLeases || next.http == client.http {
		t.Fatal("readers must share only the two short-lived logins")
	}
	if err := next.VerifyProfile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, found, err := next.ReadSubject(t.Context(), "user:alice"); !found || err != nil {
		t.Fatal("failed to reuse the selected metadata login")
	}
	if metadata, profile := loginCounts[vaultMetadataAccess].Load(), loginCounts[vaultProfileRead].Load(); metadata != 1 || profile != 1 {
		t.Fatalf("initial login counts = %d, %d", metadata, profile)
	}
	if err := clientCredentials.lock.Acquire(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	clientCredentials.leases[vaultMetadataAccess].expiresAt = time.Now()
	clientCredentials.lock.Release(1)
	previous, err := client.ReadPolicy(t.Context(), policy)
	if err != nil || !previous.Found || previous.Version != 1 || previous.CASRequired {
		t.Fatalf("metadata read after expiry returned %+v, %v", previous, err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := client.WritePolicy(canceled, previous, metadataFixturePolicy); !errors.Is(err, errVaultMetadataIO) || writes.Load() != 0 {
		t.Fatalf("canceled policy write returned %v after %d requests", err, writes.Load())
	}
	denyWrite.Store(true)
	if _, err := client.WritePolicy(t.Context(), previous, metadataFixturePolicy); !errors.Is(err, errVaultMetadataIO) || writes.Load() != 1 {
		t.Fatalf("policy refusal returned %v after %d writes", err, writes.Load())
	}
	if got, err := next.ReadPolicy(t.Context(), policy); err != nil || got != previous {
		t.Fatalf("metadata read after denial returned %+v, %v", got, err)
	}
	if metadata, profile := loginCounts[vaultMetadataAccess].Load(), loginCounts[vaultProfileRead].Load(); metadata != 3 || profile != 1 {
		t.Fatalf("login counts after expiry and denial = %d, %d", metadata, profile)
	}
	rotated := config
	auth := *config.CertificateAuth
	auth.Metadata.Certificate = openBaoProjectionTestLeaf(t, auth.Metadata.Certificate.Leaf.Subject.CommonName, 142)
	rotated.CertificateAuth = &auth
	changed, err := NewVaultMetadataClient(rotated)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(changed.Close)
	changedCredentials := changed.credentials.(*openBaoMetadataCredentials)
	if changedCredentials.openBaoLeases == nextCredentials.openBaoLeases || changedCredentials.leases != ([2]openBaoMetadataLease{}) {
		t.Fatal("renewed client certificate carried forward prior logins")
	}
	fresh, err := NewVaultMetadataClient(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fresh.Close)
	freshCredentials := fresh.credentials.(*openBaoMetadataCredentials)
	if freshCredentials.openBaoLeases == nextCredentials.openBaoLeases || freshCredentials.openBaoLeases == changedCredentials.openBaoLeases {
		t.Fatal("rollback resurrected a cached login")
	}
}

func TestOpenBaoCertificateLoginRequiresExactNativeLease(t *testing.T) {
	login := openBaoMetadataLogin{role: "metadata", policy: "projection-metadata", entity: metadataFixtureDirect, commonName: "metadata-leaf"}
	for _, test := range []struct {
		name, field string
		value       any
	}{
		{"valid lease", "", nil},
		{"foreign entity", "entity_id", metadataFixtureAliasID},
		{"different role", "metadata", map[string]string{"cert_name": "alternate", "common_name": login.commonName}},
		{"different certificate name", "metadata", map[string]string{"cert_name": login.role, "common_name": "another-leaf"}},
		{"root token policy", "token_policies", []string{"root"}},
		{"added default policy", "policies", []string{"default", login.policy}},
		{"additional identity policy", "identity_policies", []string{"attached-policy"}},
		{"long lease", "lease_duration", 31},
		{"missing lease", "lease_duration", nil},
		{"parented", "orphan", false},
		{"batch token", "token_type", "batch"},
	} {
		t.Run(test.name, func(t *testing.T) {
			auth := openBaoProjectionTestAuth(login.role, login.policy, login.entity, login.commonName)
			if test.field != "" {
				auth[test.field] = test.value
			}
			body, err := json.Marshal(openBaoProjectionTestLogin(auth))
			if err != nil {
				t.Fatal(err)
			}
			token, ttl := login.decodeToken(body)
			if (token != "" && ttl == 30*time.Second) != (test.field == "") {
				t.Fatal("unexpected validation result for the native certificate lease")
			}
		})
	}
}

func openBaoProjectionTestAuth(role, policy, entity, commonName string) map[string]any {
	return map[string]any{
		"client_token": "hvs.test-login", "accessor": "test-accessor", "entity_id": entity,
		"policies": []string{policy}, "token_policies": []string{policy}, "lease_duration": 30,
		"metadata":  map[string]string{"cert_name": role, "common_name": commonName},
		"renewable": true, "token_type": "service", "orphan": true, "num_uses": 0,
	}
}

func openBaoProjectionTestLogin(auth map[string]any) map[string]any {
	return map[string]any{"request_id": metadataFixtureConfigID, "lease_id": "", "lease_duration": 0, "renewable": false,
		"mount_type": "", "auth": auth}
}

func openBaoProjectionTestToken(role string, count int32) string {
	return fmt.Sprintf("hvs.%s-%d", role, count)
}

func openBaoProjectionTestLeaf(t *testing.T, name string, serial int64) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: private, Leaf: leaf}
}
