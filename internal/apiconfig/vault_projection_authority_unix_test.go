//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestInstalledVaultProjectionAuthorityUsesDedicatedListener(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	server := effectTestCertificate(t, dir, ca, key, "candidate-https",
		"spiffe://fixture.test/iori/vault-candidates", x509.ExtKeyUsageServerAuth, 41)
	effect := effectTestCertificate(t, dir, ca, key, "effect-iam",
		"spiffe://fixture.test/iori/vault-effect-iam", x509.ExtKeyUsageClientAuth, 42)
	profile := VaultProjectionAuthorityConfig{
		Listen:     ControllerListener{Address: ":11443", CertificateFile: server.CertificateFile, KeyFile: server.KeyFile, ClientCAFile: ca},
		CallerURIs: []string{"spiffe://fixture.test/projector/proof", "spiffe://fixture.test/projector/reconciler"},
		Projects:   []vaultgrant.RoleProject{{AccountID: "acc1", ProjectID: "prj1"}},
		Timeout:    Duration(2 * time.Second),
		Kaname:     KanameScopedPeer{Address: "kaname.fixture.test:9443", PeerURI: "spiffe://fixture.test/kaname/iam", TLS: effect},
	}
	var installed apiruntime.Config
	installed.Listeners.PublicAddress = ":8443"
	installed.Listeners.PrivateAddress = ":9443"
	installed.Listeners.OpsAddress = ":8081"
	installed.Vault.Protected = &apiruntime.ProtectedVaultConfig{}
	installed.Vault.Transport.AuthMode = vaultkv.AuthProtectedOAuth
	config := Config{VaultProjectionAuthority: &profile}
	loaded, peer, err := config.loadVaultProjectionAuthority(installed)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Listener.Addr != ":11443" || loaded.Listener.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert ||
		loaded.Listener.TLSConfig.MinVersion != tls.VersionTLS13 || loaded.Listener.Handler != nil ||
		len(loaded.Handler.CallerURIs) != 2 || peer.Address != profile.Kaname.Address {
		t.Fatal("projection authority did not load its private TLS listener and separate IAM client")
	}
	for _, test := range []struct {
		name string
		edit func(*apiruntime.Config)
	}{
		{"public address", func(c *apiruntime.Config) { c.Listeners.PublicAddress = profile.Listen.Address }},
		{"private address", func(c *apiruntime.Config) { c.Listeners.PrivateAddress = profile.Listen.Address }},
		{"public certificate", func(c *apiruntime.Config) {
			c.Listeners.PublicCertificate = loaded.Listener.TLSConfig.Certificates[0]
		}},
		{"IAM certificate reused by admission", func(c *apiruntime.Config) { c.PublicKaname.TLSConfig = peer.TLS }},
		{"OAuth profile absent", func(c *apiruntime.Config) { c.Vault.Protected = nil }},
	} {
		t.Run(test.name, func(t *testing.T) {
			modified := installed
			test.edit(&modified)
			if result, _, err := config.loadVaultProjectionAuthority(modified); result != nil || err == nil {
				t.Fatal("unsafe projection authority profile was accepted")
			}
		})
	}
	closed := profile
	closed.Projects = []vaultgrant.RoleProject{}
	loaded, _, err = (Config{VaultProjectionAuthority: &closed}).loadVaultProjectionAuthority(installed)
	if err != nil || loaded.Handler.Projects == nil || len(loaded.Handler.Projects) != 0 ||
		loaded.Listener.TLSConfig.MinVersion != tls.VersionTLS13 || loaded.Listener.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("closed projection authority did not retain the private listener and explicit empty projects: %v", err)
	}
	closed.Projects = nil
	if result, _, err := (Config{VaultProjectionAuthority: &closed}).loadVaultProjectionAuthority(installed); result != nil || err == nil {
		t.Fatal("projection authority accepted an omitted project inventory")
	}
	optional, _, err := (Config{}).loadVaultProjectionAuthority(apiruntime.Config{})
	if err != nil || optional != nil {
		t.Fatal("optional projection authority enabled itself")
	}
}

func TestKindVaultProjectionAuthoritySharesOnlyInstalledAPIEdge(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	server := effectTestCertificate(t, dir, ca, key, "projection", "spiffe://iori-kind.local/owners/iori-api-projection",
		x509.ExtKeyUsageServerAuth, 41)
	edge := effectTestCertificate(t, dir, ca, key, "api-edge", kindKanameAPIEdgeURI, x509.ExtKeyUsageClientAuth, 42)
	profile := VaultProjectionAuthorityConfig{
		Listen:     ControllerListener{Address: ":11443", CertificateFile: server.CertificateFile, KeyFile: server.KeyFile, ClientCAFile: ca},
		CallerURIs: []string{"spiffe://iori-kind.local/projector/reconciler"},
		Projects:   []vaultgrant.RoleProject{},
		Timeout:    Duration(time.Second),
		Kaname:     KanameScopedPeer{Address: kindKanameInternal + ":9091", PeerURI: kindKanameServerURI, TLS: edge},
	}
	admission, err := (KanameAdmission{
		TLS: edge, IAMAddress: profile.Kaname.Address,
		IntrospectionURL: "https://" + kindKanameInternal + ":9097/internal/tokens/introspect",
	}).load("https://kaname.prt-kaname.svc.cluster.local:9096")
	if err != nil {
		t.Fatal(err)
	}
	installed := apiruntime.Config{PublicKaname: admission, PrivateKaname: admission}
	installed.Vault.Protected = &apiruntime.ProtectedVaultConfig{Admission: admission}
	installed.Vault.Transport.AuthMode = vaultkv.AuthProtectedOAuth
	if _, _, err := (Config{VaultProjectionAuthority: &profile}).loadVaultProjectionAuthority(installed); err != nil {
		t.Fatalf("installed API edge sharing: %v", err)
	}
	secondLeaf, err := effectTestCertificate(t, dir, ca, key, "other-api-edge", kindKanameAPIEdgeURI, x509.ExtKeyUsageClientAuth, 43).Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		edit func(*access.KanameConfig, *KanameScopedPeer)
	}{
		{"other leaf with same URI", func(a *access.KanameConfig, _ *KanameScopedPeer) { a.TLSConfig = secondLeaf }},
		{"other IAM endpoint", func(a *access.KanameConfig, _ *KanameScopedPeer) { a.IAMAddress = "other.test:9091" }},
		{"other introspection endpoint", func(a *access.KanameConfig, _ *KanameScopedPeer) {
			a.IntrospectionURL = "https://other.test:9097/internal/tokens/introspect"
		}},
		{"other server anchor", func(a *access.KanameConfig, _ *KanameScopedPeer) {
			a.TLSConfig = a.TLSConfig.Clone()
			a.TLSConfig.RootCAs = x509.NewCertPool()
		}},
		{"other server identity", func(_ *access.KanameConfig, p *KanameScopedPeer) { p.PeerURI = "spiffe://kaname.local/other" }},
		{"dedicated revocation identity", func(a *access.KanameConfig, _ *KanameScopedPeer) { a.RevocationTLSConfig = a.TLSConfig }},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad, config := installed, profile
			test.edit(&bad.PublicKaname, &config.Kaname)
			if _, _, err := (Config{VaultProjectionAuthority: &config}).loadVaultProjectionAuthority(bad); err == nil {
				t.Fatal("projection IAM accepted overlapping identities")
			}
		})
	}
}
