//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

func TestScopedObservationLoadPinsConfiguredIdentityAndJournal(t *testing.T) {
	config, loaded := scopedObservationTestConfig(t)
	scoped, guards, _, closeScoped, err := config.loadScopedObservation(t.Context(), loaded)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := closeScoped(); err != nil {
			t.Error(err)
		}
	})
	first := config.Runtime.ScopedObservation.Slots[0]
	if len(scoped) != 1 || len(guards) != 0 || scoped[0].ID != first.ID || scoped[0].Profile != first.Profile || scoped[0].Owner.Identity != first.OwnerURI ||
		scoped[0].Signer == nil || scoped[0].Openings == nil {
		t.Fatal("API lost an installed slot or credential")
	}
	if journal, ok := scoped[0].Journal.(*walauthority.EtcdObservationJournal); !ok ||
		fmt.Sprintf("%x", journal.Authority()) != first.Opening.AuthoritySHA256 {
		t.Fatal("API did not wire the statically pinned native journal")
	}

	config.Runtime.ScopedObservation = nil
	if slots, guards, _, release, err := config.loadScopedObservation(t.Context(), apiruntime.Config{}); err != nil || len(slots) != 0 || len(guards) != 0 || release() != nil {
		t.Fatalf("disabled feature had runtime dependencies: %v", err)
	}
}

func TestScopedObservationLoadRejectsWrongTrustOrWriter(t *testing.T) {
	config, loaded := scopedObservationTestConfig(t)
	for _, tt := range []struct {
		name   string
		change func(*Config, *scopedObservationSlot)
	}{
		{"authority pin", func(_ *Config, s *scopedObservationSlot) { s.Opening.AuthoritySHA256 = strings.Repeat("2", 64) }},
		{"transport peer", func(_ *Config, s *scopedObservationSlot) { s.Profile.PeerURI = "spiffe://site.test/uninstalled" }},
		{"wrong client", func(_ *Config, s *scopedObservationSlot) { s.Profile.ClientID = "client-b" }},
		{"wrong account", func(_ *Config, s *scopedObservationSlot) { s.Profile.AccountID = "account-b" }},
		{"wrong subject", func(_ *Config, s *scopedObservationSlot) { s.Profile.SubjectID = "service_account:controller-b" }},
		{"wrong receipt owner", func(_ *Config, s *scopedObservationSlot) { s.OwnerURI = "spiffe://site.test/other-effect" }},
		{"wrong issuer key", func(_ *Config, s *scopedObservationSlot) { s.Opening.PublicKey = s.Opening.Steps[0].PublicKey }},
		{"reused proof key", func(c *Config, s *scopedObservationSlot) {
			c.Runtime.AssignmentProof.Keys = []ProofKey[FenceScope]{{PublicKey: s.Opening.PublicKey}}
		}},
		{"writer name", func(c *Config, _ *scopedObservationSlot) {
			c.Runtime.ScopedObservation.Journal.WriterCommonName = "other-writer"
		}},
		{"writer the same as WAL client", func(c *Config, _ *scopedObservationSlot) {
			c.Platform.WAL.Owner.TLS = c.Runtime.ScopedObservation.Journal.Quorum.TLS
		}},
		{"overlapping WAL key", func(c *Config, _ *scopedObservationSlot) {
			c.Runtime.ScopedObservation.Journal.Prefix = c.Runtime.ScopedObservation.Journal.Quorum.Key + "/observations"
		}},
		{"cyclic dependency", func(_ *Config, s *scopedObservationSlot) { s.Opening.Steps[0].Predecessors = []int{1} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			changed := config
			profile := *config.Runtime.ScopedObservation
			profile.Slots = slices.Clone(profile.Slots)
			profile.Slots[0].Opening.Steps = slices.Clone(profile.Slots[0].Opening.Steps)
			changed.Runtime.ScopedObservation = &profile
			tt.change(&changed, &profile.Slots[0])
			scoped, guards, _, release, err := changed.loadScopedObservation(t.Context(), loaded)
			if err == nil || len(scoped) != 0 || len(guards) != 0 || release != nil {
				t.Fatalf("invalid configuration yielded a scoped authority: %v", err)
			}
		})
	}
}

func scopedObservationTestConfig(t *testing.T) (Config, apiruntime.Config) {
	t.Helper()
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	writer := writeScopedObservationWriter(t, dir, ca, caKey)
	wal := effectTestCertificate(t, dir, ca, caKey, "wal", "spiffe://site.test/wal-client", x509.ExtKeyUsageClientAuth, 12)
	controller := apigrpc.ControllerProfile{PeerURI: "spiffe://site.test/effect-actor",
		SubjectID: "service_account:controller-a", ClientID: "client-a", AccountID: "account-a"}
	raw, err := json.Marshal(controllerProfilesDocument{Version: 1, InstallationID: "iori-a", Profiles: []apigrpc.ControllerProfile{controller}})
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := LoadControllerProfiles("iori-a", writeFile(t, dir, "profiles.json", raw, 0400))
	if err != nil {
		t.Fatal(err)
	}
	loaded := apiruntime.Config{
		Controllers: profiles, PrivateKaname: access.KanameConfig{ServiceAccountClients: map[string]string{"client-a": "controller-a"}},
		Vault: apiruntime.VaultConfig{Protected: &apiruntime.ProtectedVaultConfig{}},
	}
	const admission = "/iori/iori-a/wal-admission"
	const prefix = "/iori/iori-a/observations"
	authority := sha256.Sum256([]byte("iori/etcd-observation/v1\x00iori-a\x00" + admission + "\x00" + prefix + "\x0042"))
	seed := bytes.Repeat([]byte{42}, ed25519.SeedSize)
	pub := func(seed []byte) string {
		return base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	}
	profile := map[string]any{
		"openingSeedFile": writeFile(t, dir, "observation.seed", seed, 0400),
		"journal": map[string]any{
			"prefix": prefix, "writerCommonName": "native-observation-writer", "slots": 2,
			"quorum": map[string]any{
				"key": admission, "clusterId": "2a", "tls": writer, "timeout": "100ms",
				"endpoints": []walQuorumEndpoint{{Address: "127.0.0.1:1", MemberID: "1", CertificateSHA256: strings.Repeat("1", 64)}},
			},
		},
		"slots": []scopedObservationSlot{{
			ID: "effect-a", Profile: controller, OwnerURI: "spiffe://site.test/effect-receipt",
			Target: scopedObservationTarget{AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-00000000000000001",
				EnvironmentID: "ien-00000000000000001", ClusterID: "cluster-a", ControllerID: "controller-a",
				WorkloadTargetID: "workloads-a", ComponentID: "component-a"},
			Opening: scopedObservationOpeningConfig{CoordinatorURI: "spiffe://site.test/guard", IssuerURI: "spiffe://site.test/iori",
				KeyID: "issuer-key", PublicKey: pub(seed), AuthoritySHA256: fmt.Sprintf("%x", authority),
				Steps: []scopedObservationStepConfig{{Role: "effect", OwnerURI: "spiffe://site.test/effect-receipt", KeyID: "effect-key",
					PublicKey: pub(bytes.Repeat([]byte{43}, ed25519.SeedSize))}}},
		}},
	}
	raw, err = json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	var decoded scopedObservationAPIConfig
	if err := decodeStrictJSON(raw, &decoded, "scoped observation test configuration"); err != nil {
		t.Fatal(err)
	}
	config := Config{InstallationID: "iori-a", Runtime: RuntimeConfig{ScopedObservation: &decoded}}
	config.Platform.WAL.Owner.TLS = wal
	return config, loaded
}

func writeScopedObservationWriter(t *testing.T, dir, caFile, caKey string) MTLS {
	t.Helper()
	ca, err := tls.LoadX509KeyPair(caFile, caKey)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(11), NotBefore: ca.Leaf.NotBefore, NotAfter: ca.Leaf.NotAfter,
		Subject: pkix.Name{CommonName: "native-observation-writer"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Leaf, public, ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return MTLS{CAFile: caFile,
		CertificateFile: writeFile(t, dir, "writer.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644),
		KeyFile:         writeFile(t, dir, "writer.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600)}
}
