//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/scopedprofile"
)

func TestWorkloadProfileOwnerOpensFromStrictConfiguration(t *testing.T) {
	cfg, guard, other, _ := profileOwnerFixture(t)
	raw, err := json.Marshal(struct {
		scopedWorkloadProfileOwnerConfiguration
		Timeout string `json:"timeout"`
	}{cfg, cfg.Timeout.Value().String()})
	if err != nil {
		t.Fatal(err)
	}
	dir := protectedFixtureDir(t)
	server, err := OpenWorkloadProfileOwner(writeFile(t, dir, "profile.json", raw, 0400))
	if err != nil {
		t.Fatal(err)
	}
	if server.Addr != cfg.Reader.Address || server.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert ||
		server.TLSConfig.MinVersion != tls.VersionTLS13 || server.Handler == nil {
		t.Fatal("Profile owner did not install its private TLS listener")
	}
	checkedPeer := func(leaf *x509.Certificate) tls.ConnectionState {
		return tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf},
			VerifiedChains: [][]*x509.Certificate{{leaf}}}
	}
	guardState, otherState := checkedPeer(guard), checkedPeer(other)
	if server.TLSConfig.VerifyConnection(guardState) != nil || server.TLSConfig.VerifyConnection(otherState) == nil {
		t.Fatal("TLS accepted a certificate outside the exact Guard SPKI enrollment")
	}
	withBearer := httptest.NewRequest(http.MethodPost, scopedprofile.Path, strings.NewReader("{}"))
	withBearer.TLS = &guardState
	withBearer.Header.Set("Authorization", "Bearer unrelated")
	reply := httptest.NewRecorder()
	server.Handler.ServeHTTP(reply, withBearer)
	if reply.Code != http.StatusForbidden {
		t.Fatalf("Profile accepted an Authorization header: HTTP %d", reply.Code)
	}
	noOtherRoute := httptest.NewRequest(http.MethodGet, "/v1/workload-plan", nil)
	reply = httptest.NewRecorder()
	server.Handler.ServeHTTP(reply, noOtherRoute)
	if reply.Code != http.StatusNotFound {
		t.Fatalf("unexpected route on the Profile owner listener: HTTP %d", reply.Code)
	}
	for _, field := range []string{"database", "vaultTokenFile", "bearerFile"} {
		extra := append([]byte(`{"`+field+`":"unexpected",`), raw[1:]...)
		file := writeFile(t, dir, field+".json", extra, 0400)
		if server, err := OpenWorkloadProfileOwner(file); err == nil || server != nil {
			t.Fatalf("Profile owner accepted an unrelated credential field: %s", field)
		}
	}
	legacy := append([]byte(`{"kubernetes":{"origin":"https://kubernetes.site.test","caFile":"/run/ca.crt","readTokenFile":"/run/token"},`), raw[1:]...)
	if server, err := OpenWorkloadProfileOwner(writeFile(t, dir, "legacy-profile.json", legacy, 0400)); err == nil || server != nil {
		t.Fatal("Profile owner accepted a Kubernetes fallback alongside its identity authority")
	}
}

func TestWorkloadProfileOwnerRejectsConflictingEnrollment(t *testing.T) {
	fixture, _, _, _ := profileOwnerFixture(t)
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	otherReader := effectTestCertificate(t, dir, ca, caKey, "delivery-profile-reader", deliveryProfileCaller, x509.ExtKeyUsageClientAuth, 83)
	for _, test := range []struct {
		name   string
		change func(*scopedWorkloadProfileOwnerConfiguration)
	}{
		{"missing Guard pin", func(c *scopedWorkloadProfileOwnerConfiguration) { c.GuardPeerKeySHA256 = "" }},
		{"wrong Claim pin", func(c *scopedWorkloadProfileOwnerConfiguration) { c.ClaimPeerKeySHA256 = strings.Repeat("c", 64) }},
		{"same inbound and outbound pins", func(c *scopedWorkloadProfileOwnerConfiguration) { c.GuardPeerKeySHA256 = c.ClaimPeerKeySHA256 }},
		{"same Guard and signed coordinator URI", func(c *scopedWorkloadProfileOwnerConfiguration) { c.GuardPeerURI = c.Opening.CoordinatorURI }},
		{"missing identity authority", func(c *scopedWorkloadProfileOwnerConfiguration) { c.MaterialAuthority = nil }},
		{"insecure identity authority", func(c *scopedWorkloadProfileOwnerConfiguration) {
			c.MaterialAuthority.Origin = "http://authority.site.test"
		}},
		{"unexpected identity authority peer", func(c *scopedWorkloadProfileOwnerConfiguration) {
			c.MaterialAuthority.PeerURI = c.Coordinator.PeerURI
		}},
		{"wrong identity authority client role", func(c *scopedWorkloadProfileOwnerConfiguration) { c.MaterialAuthority.TLS = otherReader }},
		{"identity authority reuses Claim key path", func(c *scopedWorkloadProfileOwnerConfiguration) {
			c.MaterialAuthority.TLS.KeyFile = c.Coordinator.TLS.KeyFile
		}},
		{"identity authority key reused by Guard", func(c *scopedWorkloadProfileOwnerConfiguration) {
			c.GuardPeerKeySHA256 = scopedOwnerTestPin(scopedOwnerTestLeaf(t, c.MaterialAuthority.TLS))
		}},
		{"Profile uses opening Effect as predecessor", func(c *scopedWorkloadProfileOwnerConfiguration) { c.Layout.After = 1 }},
		{"receipt key used to sign proof", func(c *scopedWorkloadProfileOwnerConfiguration) { c.Proof.Key.PublicKey = c.Opening.Steps[3].PublicKey }},
		{"TLS key used to sign receipt", func(c *scopedWorkloadProfileOwnerConfiguration) {
			c.GuardPeerKeySHA256 = profileOwnerTestSigningPin(t, c.Opening.Steps[3].PublicKey)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := fixture
			materialAuthority := *fixture.MaterialAuthority
			config.MaterialAuthority = &materialAuthority
			test.change(&config)
			if server, err := config.open(); err == nil || server != nil {
				t.Fatal("conflicting Profile credentials or graph accepted")
			}
		})
	}
}

func TestWorkloadProfileOwnerInstallsMultiPhaseReaders(t *testing.T) {
	cfg, guard, other, projection := profileOwnerFixture(t)
	cfg.ProjectionPeerURI, cfg.ProjectionPeerKeySHA256 = projection.URIs[0].String(), scopedOwnerTestPin(projection)
	single := cfg.Opening.Steps
	cfg.Opening.Steps = scopedOwnerTestDeployment(single[0], single[1], single[3])
	cfg.Layout = scopedProfileOwnerLayout{}
	raw, err := json.Marshal(struct {
		scopedWorkloadProfileOwnerConfiguration
		Timeout string `json:"timeout"`
	}{cfg, cfg.Timeout.Value().String()})
	if err != nil {
		t.Fatal(err)
	}
	server, err := OpenWorkloadProfileOwner(writeFile(t, protectedFixtureDir(t), "profile-multi.json", raw, 0400))
	if err != nil {
		t.Fatalf("multi-phase Profile did not install: %v", err)
	}
	for _, leaf := range []*x509.Certificate{guard, projection} {
		if err := server.TLSConfig.VerifyConnection(scopedOwnerTestPeer(leaf)); err != nil {
			t.Fatalf("Profile rejected an enrolled reader: %v", err)
		}
	}
	if server.TLSConfig.VerifyConnection(scopedOwnerTestPeer(other)) == nil {
		t.Fatal("Profile accepted an alternate key for an enrolled URI")
	}
	for _, edit := range []func(*scopedWorkloadProfileOwnerConfiguration){
		func(c *scopedWorkloadProfileOwnerConfiguration) { c.ProjectionPeerKeySHA256 = "" },
		func(c *scopedWorkloadProfileOwnerConfiguration) { c.ProjectionPeerKeySHA256 = c.ClaimPeerKeySHA256 },
		func(c *scopedWorkloadProfileOwnerConfiguration) { c.ProjectionPeerURI = c.Opening.Steps[5].OwnerURI },
		func(c *scopedWorkloadProfileOwnerConfiguration) {
			c.Layout = scopedProfileOwnerLayout{After: 9, Profile: 10}
		},
		func(c *scopedWorkloadProfileOwnerConfiguration) { c.Opening.Steps = single },
	} {
		config := cfg
		edit(&config)
		if server, err := config.open(); err == nil || server != nil {
			t.Fatal("multi-phase Profile accepted a conflicting reader or partial graph")
		}
	}
}

func profileOwnerFixture(t *testing.T) (scopedWorkloadProfileOwnerConfiguration, *x509.Certificate, *x509.Certificate, *x509.Certificate) {
	t.Helper()
	api, _ := scopedObservationTestConfig(t)
	slot := api.Runtime.ScopedObservation.Slots[0]
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	const guardURI = "spiffe://site.test/guard-to-profile"
	guard := effectTestCertificate(t, dir, ca, caKey, "guard-to-profile", guardURI, x509.ExtKeyUsageClientAuth, 77)
	other := effectTestCertificate(t, dir, ca, caKey, "other-guard-to-profile", guardURI, x509.ExtKeyUsageClientAuth, 78)
	server := effectTestCertificate(t, dir, ca, caKey, "profile-reader", "spiffe://site.test/profile-reader", x509.ExtKeyUsageServerAuth, 79)
	claim := effectTestCertificate(t, dir, ca, caKey, "profile-claim", "spiffe://site.test/profile-claim", x509.ExtKeyUsageClientAuth, 80)
	projection := effectTestCertificate(t, dir, ca, caKey, "projection-to-profile", "spiffe://site.test/projection-to-profile", x509.ExtKeyUsageClientAuth, 81)
	identity := effectTestCertificate(t, dir, ca, caKey, "scoped-profile-to-api", deliveryScopedProfileCaller, x509.ExtKeyUsageClientAuth, 82)
	guardLeaf, otherLeaf, claimLeaf := scopedOwnerTestLeaf(t, guard), scopedOwnerTestLeaf(t, other), scopedOwnerTestLeaf(t, claim)
	pub := func(seedByte byte) string {
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seedByte}, ed25519.SeedSize))
		return base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	}
	const receiptURI = "spiffe://site.test/profile-receipt"
	before := slot.Opening.Steps[0]
	after := before
	after.Predecessors = []int{2}
	slot.Opening.Steps = []scopedObservationStepConfig{
		before,
		{Role: "plan", OwnerURI: "spiffe://site.test/plan-receipt", KeyID: "plan-receipt", PublicKey: pub(169), Predecessors: []int{1}},
		after,
		{Role: "profile", OwnerURI: receiptURI, KeyID: "profile-receipt", PublicKey: pub(170), Predecessors: []int{3}},
	}
	cfg := scopedWorkloadProfileOwnerConfiguration{
		Version: 1, InstallationID: api.InstallationID, Timeout: Duration(time.Second),
		Reader: ControllerListener{Address: "127.0.0.1:8443", CertificateFile: server.CertificateFile,
			KeyFile: server.KeyFile, ClientCAFile: server.CAFile},
		GuardPeerURI: guardURI, GuardPeerKeySHA256: scopedOwnerTestPin(guardLeaf), Slot: slot.ID, Target: slot.Target, EffectOwnerID: "effect-a",
		Coordinator:        ReadOwner{Origin: "https://api.site.test:9443", PeerURI: "spiffe://site.test/api-server", TLS: claim},
		ClaimPeerKeySHA256: scopedOwnerTestPin(claimLeaf), Opening: slot.Opening, Layout: scopedProfileOwnerLayout{After: 3, Profile: 4},
		Receipt: scopedPlanReceiptConfig{OwnerURI: receiptURI, KeyID: "profile-receipt",
			SeedFile: writeFile(t, dir, "profile.seed", bytes.Repeat([]byte{170}, ed25519.SeedSize), 0400)},
		MaterialAuthority: &ReadOwner{Origin: cnpgKindWriterFenceOrigin, PeerURI: cnpgKindWriterFenceServer, TLS: identity},
		Proof: scopedGuardProofConfig{ProfileID: "profile-a", ProfileDigest: "sha256:" + strings.Repeat("f", 64),
			Audience: "delivery-proof", Key: VaultRoleKey{Issuer: "delivery-owner", KeyID: "delivery-key", PublicKey: pub(171)}},
		VaultOrigin: "https://vault.site.test", KVMount: "config", VaultAudience: "https://vault.site.test/workload",
		KanameIssuer: "https://iam.site.test",
	}
	return cfg, guardLeaf, otherLeaf, scopedOwnerTestLeaf(t, projection)
}

func profileOwnerTestSigningPin(t *testing.T, encoded string) string {
	t.Helper()
	public, err := decodeProofKey(encoded)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}
