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
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

func TestInstalledRuntimeConfiguration(t *testing.T) {
	path := writeInstalledFixture(t)
	config, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := config.LoadRuntime()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.PrivateKaname.Issuer != loaded.PublicKaname.Issuer || loaded.PrivateKaname.Audience != "controller" ||
		loaded.AssignmentProof == nil || loaded.Registration.Proofs == nil ||
		loaded.Preconditions == nil || loaded.Cursors == nil || loaded.VaultKeys == nil {
		t.Fatal("installation trust or keys were lost")
	}
	if loaded.PublicKaname.RevocationAddress != "" || loaded.PublicKaname.RevocationTLSConfig != nil ||
		loaded.PrivateKaname.RevocationAddress != "" || loaded.PrivateKaname.RevocationTLSConfig != nil {
		t.Fatal("legacy installation configured a dedicated revocation transport")
	}
	for _, dsn := range []string{"postgres://iori_migrate@db.test/iori?sslmode=verify-full", "postgres://iori_api@db.test/other?sslmode=verify-full"} {
		invalid := config
		invalid.Database.DSNFile = writeFile(t, protectedFixtureDir(t), "other-dsn", []byte(dsn), 0600)
		if _, err := invalid.LoadRuntime(); err == nil || !strings.Contains(err.Error(), "login iori_api") {
			t.Fatalf("unregistered API profile: %v", err)
		}
	}
	peer := "spiffe://test/controller-1"
	if profile, found, err := loaded.Controllers.ReadControllerProfile(t.Context(), peer); err != nil || !found ||
		profile.SubjectID != "service_account:controller-1" {
		t.Fatalf("controller profile = %v %v %v", profile, found, err)
	}
	overlap := config
	overlap.Runtime.AssignmentProof.Keys = append([]ProofKey[FenceScope](nil), config.Runtime.AssignmentProof.Keys...)
	overlap.Runtime.AssignmentProof.Keys[0].PublicKey = config.Runtime.Registration.Keys[0].PublicKey
	if _, err := overlap.LoadRuntime(); err == nil || !strings.Contains(err.Error(), "require separate Ed25519 keys") {
		t.Fatalf("startup with the same key in both proof profiles = %v", err)
	}
	if _, err := config.LoadWAL(); err != nil {
		t.Fatal(err)
	}
	manifests, err := config.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	manifests.Close()
	profile := config.Platform.Registry.Profiles["default"]
	profile.TrustedBuild = &TrustedBuildPolicy{}
	config.Platform.Registry.Profiles["default"] = profile
	if _, err := config.LoadRegistry(); err == nil || !strings.Contains(err.Error(), "invalid trusted-build policy") {
		t.Fatalf("explicit empty trusted-build policy = %v", err)
	}
	if err := decodeStrictJSON([]byte(`{"platforms":["linux/amd64"],"trustedBuild":null}`), &profile, "registry profile"); err == nil {
		t.Fatal("trustedBuild accepted null")
	}
	if evidence, planner, err := config.LoadEffectAuthorities(t.Context(), nil, nil); err != nil || evidence == nil || planner == nil {
		t.Fatalf("installed effect authorities = %v", err)
	}
	withoutProof := config
	withoutProof.Runtime.AssignmentProof.Keys = nil
	if _, _, err := withoutProof.LoadEffectAuthorities(t.Context(), nil, nil); err == nil || !strings.Contains(err.Error(), "configure assignment planner") {
		t.Fatalf("startup with no provable planner targets = %v", err)
	}
	sharedOwner := config
	sharedOwner.Platform.Placement.Owner.PeerURI = config.Platform.Evidence.Owners["workloads"].PeerURI
	if _, _, err := sharedOwner.LoadEffectAuthorities(t.Context(), nil, nil); err == nil || !strings.Contains(err.Error(), "distinct owner identities") {
		t.Fatalf("startup with overlapping placement and effect peers = %v", err)
	}
	fixed := config
	fixed.Platform.Placement.Fixed = &FixedPlacementConfig{ReaderURI: "spiffe://test/iori/placement"}
	if _, _, err := fixed.LoadEffectAuthorities(t.Context(), nil, nil); err == nil || !strings.Contains(err.Error(), "exactly one placement authority") {
		t.Fatalf("startup with both fixed and legacy placement = %v", err)
	}
	fixed.Platform.Placement.Owner = ReadOwner{}
	if _, _, err := fixed.LoadEffectAuthorities(t.Context(), nil, nil); err == nil || !strings.Contains(err.Error(), "approved database name") {
		t.Fatalf("fixed placement started without the API database pin: %v", err)
	}
	fixed.Platform.Placement.Fixed.DatabaseName = "iori_placement"
	if _, _, err := fixed.LoadEffectAuthorities(t.Context(), nil, nil); err == nil || !strings.Contains(err.Error(), "could not read trusted placement policy") {
		t.Fatalf("fixed placement started without its pinned policy: %v", err)
	}
	initial := config
	initial.Platform.Placement = PlacementConfig{InitialWorkload: &InitialWorkloadPlacementConfig{
		AccountID: "acct", ControllerID: "controller-1", ControllerPeerURI: peer, WorkloadTargetID: "primary",
	}}
	if evidence, planner, err := initial.LoadEffectAuthorities(t.Context(), loaded.Controllers, loaded.PrivateKaname.ServiceAccountClients); err != nil || evidence == nil || planner == nil {
		t.Fatalf("initial workload placement with the existing enrolled controller: %v", err)
	}
	if _, _, err := initial.LoadEffectAuthorities(t.Context(), loaded.Controllers, nil); err == nil || !strings.Contains(err.Error(), "enrolled peer and Account") {
		t.Fatalf("initial workload placement accepted an unadmitted controller client: %v", err)
	}
	initial.Platform.Placement.InitialWorkload.AccountID = "different-account"
	if _, _, err := initial.LoadEffectAuthorities(t.Context(), loaded.Controllers, loaded.PrivateKaname.ServiceAccountClients); err == nil || !strings.Contains(err.Error(), "enrolled peer and Account") {
		t.Fatalf("initial workload placement accepted a controller from another account: %v", err)
	}
	if _, _, err := OpenRuntime(t.Context(), withoutPlatformField(t, path, "placement"), InstalledAuthorities{}); err == nil || !strings.Contains(err.Error(), "placement owner") {
		t.Fatalf("startup without a placement authority = %v", err)
	}
	if _, _, err := OpenRuntime(t.Context(), path, InstalledAuthorities{}); err == nil || !strings.Contains(err.Error(), "exact Kaname registration") {
		t.Fatalf("startup without exact Kaname registration = %v", err)
	}
	if _, err := config.LoadVaultRuntime(); err != nil {
		t.Fatal(err)
	}
	if roleOwner, err := config.loadVaultRoleOwner(); err != nil || roleOwner == nil {
		t.Fatalf("installed Vault role owner = %v", err)
	}
	withoutRoleOwner := config
	withoutRoleOwner.Platform.Vault.RoleOwner = ReferenceOwner{}
	if _, err := withoutRoleOwner.loadVaultRoleOwner(); err == nil {
		t.Fatal("accepted startup without a Vault role owner trust profile")
	}
	if _, _, err := OpenRuntime(t.Context(), withoutPlatformField(t, path, "vault"), InstalledAuthorities{}); err == nil || !strings.Contains(err.Error(), "configure Vault profile") {
		t.Fatalf("startup without installed Vault profile = %v", err)
	}
}

func TestKanameAdmissionLoadsSessionRevocation(t *testing.T) {
	baseCert, baseKey := writeInstallationCertificate(t, protectedFixtureDir(t))
	revocationCert, revocationKey := writeInstallationCertificate(t, protectedFixtureDir(t))
	const address = "session-owner.test:9443"
	profile := KanameSessionRevocation{
		Address: address,
		TLS:     MTLS{CertificateFile: revocationCert, KeyFile: revocationKey, CAFile: revocationCert},
	}
	document, err := json.Marshal(map[string]any{
		"iamAddress":        "iam.test:9091",
		"tls":               MTLS{CertificateFile: baseCert, KeyFile: baseKey, CAFile: baseCert},
		"sessionRevocation": profile,
		"timeout":           "1s",
	})
	if err != nil {
		t.Fatal(err)
	}
	var installed KanameAdmission
	if err := decodeStrictJSON(document, &installed, "Kaname admission"); err != nil {
		t.Fatal(err)
	}
	admission, err := installed.load("https://issuer.test")
	if err != nil {
		t.Fatal(err)
	}
	expected, err := profile.TLS.Load()
	if err != nil {
		t.Fatal(err)
	}
	revocation := admission.RevocationTLSConfig
	if admission.RevocationAddress != address || revocation == nil || !revocation.RootCAs.Equal(expected.RootCAs) ||
		!bytes.Equal(revocation.Certificates[0].Certificate[0], expected.Certificates[0].Certificate[0]) ||
		bytes.Equal(revocation.Certificates[0].Certificate[0], admission.TLSConfig.Certificates[0].Certificate[0]) {
		t.Fatal("session revocation did not receive its configured endpoint, certificate and trust roots")
	}
	for _, input := range []string{
		`{"sessionRevocation":null}`,
		`{"sessionRevocation":{"address":"owner.test:9443","ignored":true}}`,
		`{"sessionRevocation":{"address":"owner.test:9443","address":"other.test:9443"}}`,
	} {
		var invalid KanameAdmission
		if err := decodeStrictJSON([]byte(input), &invalid, "Kaname admission"); err == nil {
			t.Fatalf("invalid session revocation JSON was accepted: %s", input)
		}
	}
	installed.SessionRevocation.TLS.CAFile = ""
	if _, err := installed.load("https://issuer.test"); err == nil || !strings.Contains(err.Error(), "load sessionRevocation TLS") {
		t.Fatalf("session revocation with absent trust roots: %v", err)
	}
}

func withoutPlatformField(t *testing.T, path, field string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fixture map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	var platform map[string]json.RawMessage
	if err := json.Unmarshal(fixture["platform"], &platform); err != nil {
		t.Fatal(err)
	}
	delete(platform, field)
	fixture["platform"], err = json.Marshal(platform)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, protectedFixtureDir(t), "without-"+field+".json", raw, 0600)
}

func writeInstalledFixture(t *testing.T) string {
	t.Helper()
	directory := protectedFixtureDir(t)
	cert, key := writeInstallationCertificate(t, directory)
	registrationKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fenceKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, metadataKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	metadataSeed := writeFile(t, directory, "vault-metadata.seed", metadataKey.Seed(), 0600)
	roleKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	grantKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	grantDER, err := x509.MarshalPKIXPublicKey(&grantKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	grantPublic := writeFile(t, directory, "vault-grant.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: grantDER}), 0600)
	tls := MTLS{CertificateFile: cert, KeyFile: key, CAFile: cert}
	profiles := writeFile(t, directory, "controllers.json", []byte(`{"version":1,"installationId":"test","profiles":[
		{"peerUri":"spiffe://test/controller-1","subjectId":"service_account:controller-1","clientId":"cont-key","accountId":"acct"}]}`), 0600)
	dsn := writeFile(t, directory, "pg-dsn", []byte("postgres://iori_api@db.test/iori?sslmode=verify-full"), 0600)
	makeRing := func(name string, marker byte) KeyRing {
		file := writeFile(t, directory, name, bytes.Repeat([]byte{marker}, 32), 0600)
		return KeyRing{Active: "v1", Files: map[string]string{"v1": file}}
	}
	owner := func(name string) ReadOwner {
		return ReadOwner{Origin: "https://" + name + ".test", PeerURI: "spiffe://test/" + name, TLS: tls}
	}
	admission := func(audience string) map[string]any {
		return map[string]any{
			"introspectionUrl": "https://kaname.test/internal/tokens/introspect", "iamAddress": "kaname.test:9443", "timeout": "1s",
			"audience": audience, "serviceAccountClients": map[string]string{"cont-key": "controller-1"}, "tls": tls,
		}
	}
	raw, err := json.Marshal(map[string]any{
		"version": 1, "installationId": "test", "shutdownTimeout": "4s",
		"public":  HTTPSListener{Address: "0.0.0.0:8443", CertificateFile: cert, KeyFile: key},
		"private": ControllerListener{Address: "0.0.0.0:9443", CertificateFile: cert, KeyFile: key, ClientCAFile: cert},
		"ops":     OpsListener{Address: "127.0.0.1:8081"}, "database": Database{DSNFile: dsn, CAFile: cert},
		"preconditionKeys": makeRing("preconditions", 1), "cursorKeys": makeRing("cursors", 2), "vaultDigestKeys": makeRing("vault-digest", 3),
		"runtime": map[string]any{
			"controllerProfilesFile": profiles, "kanameIssuer": "https://issuer.test",
			"publicKaname": admission("public"), "privateKaname": admission("controller"),
			"registration": RegistrationConfig{
				CatalogRevision: "catalog-v1", ModelRevision: "42", ModelDigest: "sha256:" + strings.Repeat("f", 64),
				Audience: "registration", Provisioners: []Provisioner{{SubjectID: "service_account:provisioner", ClientID: "prov-key", Name: "prov"}},
				Keys: []RegistrationKey{{Issuer: "prov", KeyID: "v1", PublicKey: base64.RawURLEncoding.EncodeToString(registrationKey),
					Scopes: []RegistrationScope{{Kind: "application", AccountID: "acct", ProjectID: "proj", ProvisionerProfile: "prov"}}}},
			},
			"assignmentProof": AssignmentProof{Audience: "assignments",
				Keys: []ProofKey[FenceScope]{{Issuer: "workloads", KeyID: "v1", PublicKey: base64.RawURLEncoding.EncodeToString(fenceKey),
					Scopes: []FenceScope{{Kind: "workloads", TargetID: "primary", Mechanism: "fenced_at_owner"}}}}},
		},
		"platform": map[string]any{
			"wal": map[string]any{"owner": owner("wal"), "timeout": "1s"},
			"registry": map[string]any{
				"timeout": "1s", "defaultProfileId": "default", "profiles": map[string]PlatformProfile{"default": {Platforms: []string{"linux/amd64"}}},
				"registries": map[string]RegistryOwner{"registry.test": {
					ID: "provider", Endpoint: "https://images.test/v1/check-manifest", PeerURI: "spiffe://test/owners/registry", TLS: tls,
				}},
			},
			"evidence": map[string]any{
				"owners":  map[string]ReadOwner{"workloads": owner("workloads")},
				"targets": []EvidenceTarget{{Kind: "workloads", TargetID: "primary", OwnerID: "workloads"}},
			},
			"placement": map[string]any{"owner": owner("placement"), "timeout": "2s"},
			"references": map[string]any{
				"routes":    map[string]any{"owner": owner("routes"), "timeout": "1s"},
				"databases": map[string]any{"owner": owner("databases"), "timeout": "1s"},
			},
			"vault": map[string]any{
				"origin": "https://vault.test", "namespace": "installation/test", "jwtMount": "jwt-user", "kvMount": "iori",
				"caFile": cert, "timeout": "2s", "profileDigest": "sha256:" + strings.Repeat("d", 64),
				"tokenTtlSeconds": 5, "tokenExplicitMaxTtlSeconds": 5, "caller": "spiffe://test/iori", "exchangeAudience": "exchange",
				"metadataKey": map[string]any{"issuer": "iori", "keyId": "metadata-v1", "seedFile": metadataSeed},
				"roleKey":     map[string]any{"issuer": "vault-role", "keyId": "role-v1", "publicKey": base64.RawURLEncoding.EncodeToString(roleKey)},
				"roleOwner":   map[string]any{"owner": owner("vault-role"), "timeout": "2s"},
				"grant":       map[string]any{"issuer": "https://grant.test", "audience": "vault", "keyId": "grant-v1", "publicKeyFile": grantPublic},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, directory, "installed.json", raw, 0600)
}

func writeInstallationCertificate(t *testing.T, directory string) (cert, key string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	keyBytes, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, directory, "leaf.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644),
		writeFile(t, directory, "leaf.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes}), 0600)
}
