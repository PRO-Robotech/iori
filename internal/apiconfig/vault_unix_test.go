//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const fixtureVaultOrigin = "https://vault.test"

func TestLoadVaultRuntimePinsProtectedFiles(t *testing.T) {
	config, dir, rsaKey := vaultConfigFixture(t)
	vault, err := config.LoadVaultRuntime()
	if err != nil {
		t.Fatal(err)
	}
	raw := config.Platform.Vault
	metadata := ed25519.NewKeyFromSeed(vaultConfigSeed(1))
	role := ed25519.NewKeyFromSeed(vaultConfigSeed(2)).Public().(ed25519.PublicKey)
	if vault.Transport.Origin != fixtureVaultOrigin || vault.Transport.RootCAs == nil || vault.Transport.RootCAs.Equal(x509.NewCertPool()) ||
		vault.Transport.AuthMode != "" || vault.Grant.AuthMode != "" ||
		vault.Transport.Namespace != "" || vault.Transport.JWTMount != raw.JWTMount || vault.Transport.KVMount != raw.KVMount ||
		vault.Transport.Timeout != 3*time.Second || vault.InstallationID != config.InstallationID ||
		vault.ProfileDigest != raw.ProfileDigest || vault.TokenTTLSeconds != 4 || vault.TokenExplicitMaxTTLSeconds != 5 ||
		vault.Caller != raw.Caller || vault.ExchangeAudience != raw.ExchangeAudience ||
		vault.MetadataKey.Issuer != raw.MetadataKey.Issuer || vault.MetadataKey.KeyID != raw.MetadataKey.KeyID ||
		!bytes.Equal(vault.MetadataKey.Key, metadata) || vault.RoleKey.Issuer != raw.RoleKey.Issuer ||
		vault.RoleKey.KeyID != raw.RoleKey.KeyID || !bytes.Equal(vault.RoleKey.Key, role) ||
		vault.Grant.Issuer != raw.Grant.Issuer || vault.Grant.Audience != raw.Grant.Audience ||
		vault.Grant.KeyID != raw.Grant.KeyID || vault.Grant.PublicKey == nil ||
		!vault.Grant.PublicKey.Equal(&rsaKey.PublicKey) {
		t.Fatal("loader lost a Vault installation pin or key")
	}

	config.Platform.Vault.Timeout = Duration(2 * time.Second)
	config.Platform.Vault.Namespace = "installation/iori"
	newKey := ed25519.NewKeyFromSeed(vaultConfigSeed(5))
	config.Platform.Vault.MetadataKey.SeedFile = writeFile(t, dir, "tls.key", signingKeyPEM(t, newKey), 0600)
	changed, err := config.LoadVaultRuntime()
	if err != nil || changed.Transport.Timeout != 2*time.Second || changed.Transport.Namespace != "installation/iori" ||
		!newKey.Equal(changed.MetadataKey.Key) || !metadata.Equal(vault.MetadataKey.Key) {
		t.Fatalf("explicit profile or key pin isolation was lost: %v", err)
	}
}

func TestLoadVaultRuntimeSelectsDirectKanameJWT(t *testing.T) {
	config, _, _ := vaultConfigFixture(t)
	profile := &config.Platform.Vault
	profile.AuthMode = vaultkv.AuthKanameJWT
	profile.JWTMount = ""
	profile.TokenTTLSeconds, profile.TokenExplicitMaxTTLSeconds = 0, 0
	loaded, err := config.LoadVaultRuntime()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Transport.AuthMode != vaultkv.AuthKanameJWT || loaded.Grant.AuthMode != vaultkv.AuthKanameJWT ||
		loaded.Transport.JWTMount != "" || loaded.TokenTTLSeconds != 0 || loaded.TokenExplicitMaxTTLSeconds != 0 ||
		loaded.Grant.Issuer != profile.Grant.Issuer || loaded.Grant.Audience != profile.Grant.Audience ||
		loaded.Grant.PublicKey == nil || loaded.Transport.RootCAs == nil {
		t.Fatal("loader lost a direct Kaname JWT profile pin")
	}
	for _, test := range []struct {
		name   string
		mutate func(*VaultConfig)
		want   string
	}{
		{"unknown mode", func(v *VaultConfig) { v.AuthMode = "unknown" }, "authentication mode"},
		{"login mount", func(v *VaultConfig) { v.JWTMount = "jwt/iori" }, "mount"},
		{"login TTL", func(v *VaultConfig) { v.TokenTTLSeconds = 5 }, "zero Vault token TTLs"},
		{"login maximum TTL", func(v *VaultConfig) { v.TokenExplicitMaxTTLSeconds = 5 }, "zero Vault token TTLs"},
		{"missing CA", func(v *VaultConfig) { v.CAFile = "" }, "CA file"},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := config
			test.mutate(&bad.Platform.Vault)
			if _, err := bad.LoadVaultRuntime(); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("configuration error = %v, want %s", err, test.want)
			}
		})
	}
}

func TestProtectedOAuthRejectsExchangeInKanameAuthorities(t *testing.T) {
	for _, cfg := range []KanameAuthorities{
		{VaultIssuerMethod: laboratoryVaultIssuer},
		{VaultExchange: KanameScopedPeer{Address: "lab-issuer.example:443"}},
	} {
		registration, err := cfg.openRegistration(nil)
		if registration != nil || err == nil || err.Error() != "protected Vault OAuth requires registration-only Kaname authorities" {
			t.Fatalf("protected registration accepted an external exchange configuration: %v", err)
		}
	}
}

func TestLoadVaultRuntimeSelectsProtectedOAuthWithoutExchange(t *testing.T) {
	cfg, dir, _ := vaultConfigFixture(t)
	profile := &cfg.Platform.Vault
	cert, key := writeInstallationCertificate(t, protectedFixtureDir(t))
	cfg.Runtime.KanameIssuer = "https://kaname.test"
	profile.AuthMode = vaultkv.AuthProtectedOAuth
	profile.JWTMount, profile.ExchangeAudience, profile.CAFile = "", "", ""
	profile.TokenTTLSeconds, profile.TokenExplicitMaxTTLSeconds = 0, 0
	profile.Grant = VaultGrantKey{}
	profile.Protected = &ProtectedVault{
		Kaname: KanameAdmission{IntrospectionURL: "https://kaname.test/introspect", IAMAddress: "kaname.test:9443",
			Audience: "vault-oauth", PortalClientID: "vault-client",
			TLS: MTLS{CertificateFile: cert, KeyFile: key, CAFile: cert}},
		ProofAudience: "vault-path", ProjectionAudience: "vault-projection",
		ClientBindings: map[string]string{"iori-client": "vault-client"},
		BodyKeyID:      "body-v1", BodyKeyFile: writeFile(t, dir, "vault-body-key", vaultConfigSeed(7), 0600),
	}
	loaded, err := cfg.LoadVaultRuntime()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(loaded.MetadataKey.Key)
	defer clear(loaded.Protected.BodyKey)
	if loaded.Transport.AuthMode != vaultkv.AuthProtectedOAuth || loaded.Protected.Admission.Issuer != cfg.Runtime.KanameIssuer ||
		loaded.Protected.Admission.Audience != "vault-oauth" || !loaded.Protected.Admission.RequireDirectAudience ||
		loaded.Grant.PublicKey != nil || loaded.Transport.RootCAs != nil || !bytes.Equal(loaded.Protected.BodyKey, vaultConfigSeed(7)) {
		t.Fatal("loader did not select the dedicated protected profile")
	}
	wrongBodyKey := *cfg.Platform.Vault.Protected
	pemKey := signingKeyPEM(t, ed25519.NewKeyFromSeed(vaultConfigSeed(7)))
	wrongBodyKey.BodyKeyFile = writeFile(t, dir, "invalid-body.key", pemKey, 0400)
	bad := cfg
	bad.Platform.Vault.Protected = &wrongBodyKey
	if _, err := bad.LoadVaultRuntime(); err == nil || !strings.Contains(err.Error(), "body key requires 32 raw bytes") {
		t.Fatalf("PKCS#8 material was not rejected as a symmetric body key: %v", err)
	}
	for _, mutate := range []func(*VaultConfig){
		func(v *VaultConfig) { v.Grant.Audience = "legacy-grant" },
		func(v *VaultConfig) { v.ExchangeAudience = "legacy-exchange" },
		func(v *VaultConfig) { v.TokenTTLSeconds = 1 },
		func(v *VaultConfig) { v.Protected = nil },
	} {
		mixed := cfg
		mutate(&mixed.Platform.Vault)
		if _, err := mixed.LoadVaultRuntime(); err == nil {
			t.Fatal("accepted a mixed protected/legacy profile")
		}
	}
}

func TestVaultRuntimeRejectsUnsafeUnpinnedProfile(t *testing.T) {
	config, dir, rsaKey := vaultConfigFixture(t)
	_, publicDER := vaultConfigRSAPEM(t, &rsaKey.PublicKey)
	edPublic := ed25519.NewKeyFromSeed(vaultConfigSeed(3)).Public().(ed25519.PublicKey)
	edDER, err := x509.MarshalPKIXPublicKey(edPublic)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})
	for _, test := range []struct {
		name   string
		mutate func(*VaultConfig)
		want   string
	}{
		{"http origin", func(v *VaultConfig) { v.Origin = "http://vault.test" }, "HTTPS origin"},
		{"origin path", func(v *VaultConfig) { v.Origin += "/v1" }, "HTTPS origin"},
		{"unbounded timeout", func(v *VaultConfig) { v.Timeout = Duration(time.Minute) }, "timeout"},
		{"missing CA", func(v *VaultConfig) { v.CAFile = "" }, "CA file"},
		{"wide seed permissions", func(v *VaultConfig) {
			v.MetadataKey.SeedFile = writeFile(t, dir, "world-readable-vault-seed", vaultConfigSeed(6), 0644)
		}, "metadata seed"},
		{"short seed", func(v *VaultConfig) {
			v.MetadataKey.SeedFile = writeFile(t, dir, "short-vault-seed", vaultConfigSeed(6)[:31], 0600)
		}, "metadata seed"},
		{"seed newline", func(v *VaultConfig) {
			v.MetadataKey.SeedFile = writeFile(t, dir, "oversize-vault-seed", append(vaultConfigSeed(6), '\n'), 0600)
		}, "metadata seed"},
		{"direct seed symlink", func(v *VaultConfig) {
			link := dir + "/linked-vault-seed"
			if err := os.Symlink(v.MetadataKey.SeedFile, link); err != nil {
				t.Fatal(err)
			}
			v.MetadataKey.SeedFile = link
		}, "metadata seed"},
		{"padded role key", func(v *VaultConfig) { v.RoleKey.PublicKey += "=" }, "role public key"},
		{"wrong grant public key type", func(v *VaultConfig) {
			v.Grant.PublicKeyFile = writeFile(t, dir, "ed-grant-key", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edDER}), 0644)
		}, "RSA public key"},
		{"PKCS1 grant public key", func(v *VaultConfig) {
			v.Grant.PublicKeyFile = writeFile(t, dir, "pkcs1-grant-key", pem.EncodeToMemory(&pem.Block{
				Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey),
			}), 0644)
		}, "PKIX"},
		{"trailing grant key", func(v *VaultConfig) {
			v.Grant.PublicKeyFile = writeFile(t, dir, "double-grant-keys", bytes.Join([][]byte{pemKey, pemKey}, nil), 0644)
		}, "PKIX"},
		{"garbage before grant key", func(v *VaultConfig) {
			v.Grant.PublicKeyFile = writeFile(t, dir, "leading-grant-junk", append([]byte("untrusted-comment\n"), pemKey...), 0644)
		}, "PKIX"},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := config
			test.mutate(&bad.Platform.Vault)
			_, err := bad.LoadVaultRuntime()
			if err == nil || !strings.Contains(err.Error(), test.want) || strings.Contains(err.Error(), dir) ||
				strings.Contains(err.Error(), "untrusted-comment") || strings.Contains(err.Error(), string(vaultConfigSeed(6))) {
				t.Fatalf("unexpected sanitized Vault configuration error: %v", err)
			}
		})
	}
}

func TestVaultRuntimeRejectsReusedProofSigningKeys(t *testing.T) {
	config, _, _ := vaultConfigFixture(t)
	metadataPub := vaultConfigPublicKey(1)
	rolePub := vaultConfigPublicKey(2)
	for _, test := range []struct {
		name   string
		mutate func(*Config)
	}{
		{"metadata role reuse", func(c *Config) { c.Platform.Vault.RoleKey.PublicKey = metadataPub }},
		{"registration metadata reuse", func(c *Config) {
			c.Runtime.Registration.Keys = []RegistrationKey{{PublicKey: metadataPub}}
		}},
		{"registration role reuse", func(c *Config) {
			c.Runtime.Registration.Keys = []RegistrationKey{{PublicKey: rolePub}}
		}},
		{"assignment metadata reuse", func(c *Config) {
			c.Runtime.AssignmentProof.Keys = []ProofKey[FenceScope]{{PublicKey: metadataPub}}
		}},
		{"assignment role reuse", func(c *Config) {
			c.Runtime.AssignmentProof.Keys = []ProofKey[FenceScope]{{PublicKey: rolePub}}
		}},
		{"transition metadata reuse", func(c *Config) {
			c.Runtime.TrustedBuildTransition = &TrustedBuildTransition{Proofs: AssignmentProof{
				Keys: []ProofKey[FenceScope]{{PublicKey: metadataPub}},
			}}
		}},
		{"transition role reuse", func(c *Config) {
			c.Runtime.TrustedBuildTransition = &TrustedBuildTransition{Proofs: AssignmentProof{
				Keys: []ProofKey[FenceScope]{{PublicKey: rolePub}},
			}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := config
			test.mutate(&bad)
			if _, err := bad.LoadVaultRuntime(); err == nil || !strings.Contains(err.Error(), "separate Ed25519 keys") {
				t.Fatalf("reused proof key: %v", err)
			}
		})
	}
}

func TestVaultRuntimeJSONSchemaIsClosed(t *testing.T) {
	const raw = `{"platform":{"vault":{"origin":"https://vault.test","namespace":"","jwtMount":"auth-iori","kvMount":"kv-iori","caFile":"/test/ca.pem","timeout":"2s","profileDigest":"digest","tokenTtlSeconds":4,"tokenExplicitMaxTtlSeconds":5,"caller":"spiffe://fixture/iori","exchangeAudience":"exchange","metadataKey":{"issuer":"iori","keyId":"meta","seedFile":"/test/seed"},"roleKey":{"issuer":"vault-owner","keyId":"role","publicKey":"key"},"grant":{"issuer":"kaname","audience":"vault","keyId":"grant","publicKeyFile":"/test/public.pem"}}}}`
	var config Config
	if err := decodeConfig([]byte(raw), &config); err != nil {
		t.Fatal(err)
	}
	vault := config.Platform.Vault
	if vault.TokenTTLSeconds != 4 || vault.TokenExplicitMaxTTLSeconds != 5 || vault.Timeout != Duration(2*time.Second) ||
		vault.MetadataKey.SeedFile != "/test/seed" || vault.RoleKey.PublicKey != "key" || vault.Grant.PublicKeyFile != "/test/public.pem" {
		t.Fatal("closed JSON did not decode all Vault fields")
	}
	const origin = `"origin":"https://vault.test"`
	direct := strings.Replace(raw, origin, origin+`,"authMode":"kaname-jwt"`, 1)
	if err := decodeConfig([]byte(direct), &config); err != nil || config.Platform.Vault.AuthMode != vaultkv.AuthKanameJWT {
		t.Fatalf("decode direct authentication mode: %v", err)
	}
	for _, test := range []struct{ from, to string }{
		{origin, origin + `,"authMode":null`},
		{origin, origin + `,"AuthMode":"kaname-jwt"`},
		{origin, origin + `,"authMode":"","authMode":"kaname-jwt"`},
		{`"tokenTtlSeconds":4`, `"tokenTTLSeconds":4`},
		{`"tokenTtlSeconds":4`, `"tokenTtlSeconds":"4"`},
		{`"keyId":"meta"`, `"keyId":"meta","keyId":"alias"`},
		{`"keyId":"role"`, `"keyId":"role","keyUrl":"https://elsewhere.test/"`},
		{`"publicKeyFile":"/test/public.pem"`, `"publicKeyFile":null`},
	} {
		if err := decodeConfig([]byte(strings.Replace(raw, test.from, test.to, 1)), &config); err == nil {
			t.Fatalf("accepted incorrect Vault configuration shape %s", test.to)
		}
	}
}

func vaultConfigFixture(t *testing.T) (Config, string, *rsa.PrivateKey) {
	t.Helper()
	dir := protectedFixtureDir(t)
	ca, _ := writeInstallationCertificate(t, dir)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemKey, _ := vaultConfigRSAPEM(t, &rsaKey.PublicKey)
	config := Config{
		InstallationID: "test-installation",
		Platform: PlatformConfig{Vault: VaultConfig{
			Origin: fixtureVaultOrigin, JWTMount: "jwt/iori", KVMount: "iori", CAFile: ca,
			ProfileDigest: "sha256:" + strings.Repeat("a", 64), TokenTTLSeconds: 4, TokenExplicitMaxTTLSeconds: 5,
			Caller: "spiffe://fixture/iori", ExchangeAudience: "kaname-vault-exchange",
			MetadataKey: VaultMetadataKey{Issuer: "iori", KeyID: "metadata-v1", SeedFile: writeFile(t, dir, "vault-seed", vaultConfigSeed(1), 0600)},
			RoleKey:     VaultRoleKey{Issuer: "vault-owner", KeyID: "role-v1", PublicKey: vaultConfigPublicKey(2)},
			Grant:       VaultGrantKey{Issuer: "kaname-grant", Audience: "vault-iori", KeyID: "grant-v1", PublicKeyFile: writeFile(t, dir, "grant.pem", pemKey, 0644)},
		}},
		Runtime: RuntimeConfig{
			Registration:    RegistrationConfig{Keys: []RegistrationKey{{PublicKey: vaultConfigPublicKey(3)}}},
			AssignmentProof: AssignmentProof{Keys: []ProofKey[FenceScope]{{PublicKey: vaultConfigPublicKey(4)}}},
		},
	}
	return config, dir, rsaKey
}

func vaultConfigSeed(marker byte) []byte { return bytes.Repeat([]byte{marker}, ed25519.SeedSize) }

func vaultConfigPublicKey(marker byte) string {
	key := ed25519.NewKeyFromSeed(vaultConfigSeed(marker)).Public().(ed25519.PublicKey)
	return base64.RawURLEncoding.EncodeToString(key)
}

func vaultConfigRSAPEM(t *testing.T, key *rsa.PublicKey) ([]byte, []byte) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), der
}
