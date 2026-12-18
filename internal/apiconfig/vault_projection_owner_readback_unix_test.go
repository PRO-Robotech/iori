//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

func TestOpenBaoProjectionReadbackSelectsConfiguredRole(t *testing.T) {
	for _, mode := range []string{"proof", "reconcile"} {
		t.Run(mode, func(t *testing.T) {
			cfg, profile := projectionReadbackFixture(mode)
			writeProjectionReadback(t, &cfg, profile)
			if err := cfg.loadOpenBaoReadback(); err != nil {
				t.Fatal(err)
			}
			vault := cfg.Vault
			roles := profile.Workloads[mode]
			auth := vault.OpenBaoCertificateAuth
			const user = "user:alice"
			if vault.OpenBao.MountAccessor != profile.JWTMountAccessor || auth.AuthMount != profile.AuthMount ||
				auth.ServerSPKISHA256 != profile.ServerSPKISHA256 || auth.Metadata.EntityID != roles.Metadata.EntityID ||
				auth.ProfileRead.EntityID != roles.ProfileRead.EntityID ||
				auth.ProfileRead.certificatePEMSHA256 != *roles.ProfileRead.CertificatePEMSHA256 ||
				vault.SubjectEntityIDs[user] != profile.Subjects[user].EntityID || vault.subjectAliasIDs[user] != profile.Subjects[user].AliasID {
				t.Fatal("configuration differs from the installed profile for this mode")
			}
		})
	}
}

func TestOpenBaoProjectionReadbackV2RejectsMixedOrUnpinnedProfiles(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*vaultProjectionOwnerConfig, *openBaoProjectionReadback)
	}{
		{"no client issuer", func(c *vaultProjectionOwnerConfig, _ *openBaoProjectionReadback) {
			c.Vault.OpenBaoCertificateAuth.IssuerCAFile = nil
		}},
		{"noncanonical issuer path", func(c *vaultProjectionOwnerConfig, _ *openBaoProjectionReadback) {
			path := "/projection/../issuer.pem"
			c.Vault.OpenBaoCertificateAuth.IssuerCAFile = &path
		}},
		{"issuer in v1", func(_ *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) {
			r.Version = 1
			for mode, workload := range r.Workloads {
				workload.Metadata.CertificatePEMSHA256, workload.Metadata.CertificateSPKISHA256 =
					workload.Metadata.CertificateSPKISHA256, nil
				workload.ProfileRead.CertificatePEMSHA256, workload.ProfileRead.CertificateSPKISHA256 =
					workload.ProfileRead.CertificateSPKISHA256, nil
				r.Workloads[mode] = workload
			}
		}},
		{"mixed fields in other workload", func(_ *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) {
			workload := r.Workloads["reconcile"]
			empty := ""
			workload.Metadata.CertificatePEMSHA256 = &empty
			r.Workloads["reconcile"] = workload
		}},
		{"duplicate SPKI across modes", func(_ *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) {
			workload := r.Workloads["reconcile"]
			workload.Metadata.CertificateSPKISHA256 = r.Workloads["proof"].Metadata.CertificateSPKISHA256
			r.Workloads["reconcile"] = workload
		}},
		{"uppercase SPKI", func(_ *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) {
			workload := r.Workloads["reconcile"]
			uppercase := strings.Repeat("A", 64)
			workload.Metadata.CertificateSPKISHA256 = &uppercase
			r.Workloads["reconcile"] = workload
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, profile := projectionReadbackV2Fixture("proof", "/projection/issuer.pem")
			tc.change(&cfg, &profile)
			writeProjectionReadback(t, &cfg, profile)
			if err := cfg.loadOpenBaoReadback(); err == nil {
				t.Fatal("accepted a mismatched or ambiguous readback")
			}
		})
	}
	t.Run("issuer without a readback", func(t *testing.T) {
		cfg, _ := projectionReadbackV2Fixture("proof", "/projection/issuer.pem")
		cfg.Vault.OpenBaoReadbackSubjects = nil
		if err := cfg.loadOpenBaoReadback(); err == nil {
			t.Fatal("accepted the v2 issuer in manual configuration")
		}
	})
}

func TestOpenBaoProjectionReadbackRequiresExplicitEmptySubjectInventory(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(*vaultProjectionOwnerConfig, *openBaoProjectionReadback)
		wantErr bool
	}{
		{"closed profile", func(c *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) {
			c.Vault.OpenBaoReadbackSubjects = []string{}
			clear(r.Subjects)
		}, false},
		{"missing config inventory", func(c *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) {
			c.Vault.OpenBaoReadbackSubjects = nil
			clear(r.Subjects)
		}, true},
		{"null receipt inventory", func(c *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) {
			c.Vault.OpenBaoReadbackSubjects = []string{}
			r.Subjects = nil
		}, true},
		{"foreign receipt subjects", func(c *vaultProjectionOwnerConfig, _ *openBaoProjectionReadback) {
			c.Vault.OpenBaoReadbackSubjects = []string{}
		}, true},
		{"foreign receipt digest", func(c *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) {
			c.Vault.OpenBaoReadbackSubjects = []string{}
			clear(r.Subjects)
			r.ProfileDigest = "sha256:" + strings.Repeat("e", 64)
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, profile := projectionReadbackFixture("reconcile")
			tc.change(&cfg, &profile)
			writeProjectionReadback(t, &cfg, profile)
			if err := cfg.loadOpenBaoReadback(); (err != nil) != tc.wantErr {
				t.Fatalf("loading a closed projection readback returned %v", err)
			}
			if !tc.wantErr {
				vault := cfg.Vault
				if vault.SubjectEntityIDs == nil || len(vault.SubjectEntityIDs) != 0 ||
					vault.subjectAliasIDs == nil || len(vault.subjectAliasIDs) != 0 ||
					vault.OpenBao.MountAccessor != profile.JWTMountAccessor || vault.OpenBaoCertificateAuth.AuthMount != profile.AuthMount {
					t.Fatal("closed receipt did not bind the roles to an explicit empty subject inventory")
				}
			}
		})
	}
}

func TestOpenBaoProjectionReadbackBindsDeferredHumanClient(t *testing.T) {
	const clientID = "oic-0123456789abcdefg"
	for _, tc := range []struct {
		name   string
		change func(*vaultProjectionOwnerConfig, *openBaoProjectionReadback)
	}{
		{name: "enrolled client"},
		{name: "missing receipt", change: func(_ *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) {
			r.HumanTokenPolicies = nil
		}},
		{name: "different installation", change: func(_ *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) {
			r.HumanTokenPolicies.InstallationID = "another-installation"
		}},
		{name: "malformed client", change: func(_ *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) {
			r.HumanTokenPolicies.ClientID = "not-a-native-client"
		}},
		{name: "prior subjects", change: func(c *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) {
			original, profile := projectionReadbackFixture("reconcile")
			c.Vault.OpenBaoReadbackSubjects, r.Subjects = original.Vault.OpenBaoReadbackSubjects, profile.Subjects
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, profile := projectionReadbackFixture("reconcile")
			cfg.Vault.OpenBaoReadbackSubjects = []string{}
			clear(profile.Subjects)
			cfg.Vault.OpenBao.HumanTokenPolicies = &vaultprojection.OpenBaoHumanTokenPolicies{InstallationID: cfg.InstallationID}
			profile.HumanTokenPolicies = &vaultprojection.OpenBaoHumanTokenPolicies{InstallationID: cfg.InstallationID, ClientID: clientID}
			if tc.change != nil {
				tc.change(&cfg, &profile)
			}
			writeProjectionReadback(t, &cfg, profile)
			err := cfg.loadOpenBaoReadback()
			if tc.change != nil {
				if err == nil {
					t.Fatal("invalid human client receipt was accepted")
				}
				return
			}
			if err != nil || cfg.Vault.OpenBao.HumanTokenPolicies.ClientID != clientID ||
				cfg.Vault.workloadOpenBao.HumanTokenPolicies != nil {
				t.Fatalf("deferred human binding did not resolve the expected OAuth client: %v", err)
			}
		})
	}
}

func TestOpenBaoProjectionReadbackRejectsScopeAndSourceChanges(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*vaultProjectionOwnerConfig, *openBaoProjectionReadback)
	}{
		{"foreign installation", func(_ *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) { r.InstallationID = "other" }},
		{"different profile", func(_ *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) {
			r.ProfileDigest = "sha256:" + strings.Repeat("e", 64)
		}},
		{"different JWT role", func(c *vaultProjectionOwnerConfig, _ *openBaoProjectionReadback) { c.Vault.OpenBao.Role = "other" }},
		{"different cert mount", func(_ *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) { r.AuthMount = "other" }},
		{"wrong accessor type", func(_ *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) {
			r.JWTMountAccessor = "auth_cert_wrong"
		}},
		{"configured subject omitted", func(c *vaultProjectionOwnerConfig, _ *openBaoProjectionReadback) {
			c.Vault.OpenBaoReadbackSubjects = []string{"user:bob", "service_account:app"}
		}},
		{"subject policy mismatch", func(_ *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) {
			binding := r.Subjects["user:alice"]
			binding.Policy = "other"
			r.Subjects["user:alice"] = binding
		}},
		{"shared entity and alias", func(_ *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) {
			binding := r.Subjects["user:alice"]
			binding.AliasID = r.Subjects["service_account:app"].EntityID
			r.Subjects["user:alice"] = binding
		}},
		{"missing other workload", func(_ *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) { delete(r.Workloads, "proof") }},
		{"wrong role in other workload", func(_ *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) {
			proof := r.Workloads["proof"]
			proof.ProfileRead.Role = proof.Metadata.Role
			r.Workloads["proof"] = proof
		}},
		{"shared workload certificate", func(_ *vaultProjectionOwnerConfig, r *openBaoProjectionReadback) {
			proof := r.Workloads["proof"]
			proof.Metadata.CertificatePEMSHA256 = r.Workloads["reconcile"].Metadata.CertificatePEMSHA256
			r.Workloads["proof"] = proof
		}},
		{"static JWT accessor", func(c *vaultProjectionOwnerConfig, _ *openBaoProjectionReadback) {
			c.Vault.OpenBao.MountAccessor = "auth_jwt_existing"
		}},
		{"static subject entries", func(c *vaultProjectionOwnerConfig, _ *openBaoProjectionReadback) {
			c.Vault.SubjectEntityIDs = map[string]string{"user:alice": "another"}
		}},
		{"static cert identity", func(c *vaultProjectionOwnerConfig, _ *openBaoProjectionReadback) {
			c.Vault.OpenBaoCertificateAuth.ProfileRead.EntityID = "another"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, profile := projectionReadbackFixture("reconcile")
			tc.change(&cfg, &profile)
			writeProjectionReadback(t, &cfg, profile)
			if err := cfg.loadOpenBaoReadback(); err == nil {
				t.Fatal("accepted a mismatched or ambiguous readback")
			}
		})
	}
}

func TestOpenBaoProjectionReadbackUsesTrimmedInstalledPEM(t *testing.T) {
	dir := protectedFixtureDir(t)
	path, key := writeTLSFiles(t, dir)
	certPEM, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	padded := []byte("\n" + string(certPEM) + "\n\t")
	path = writeFile(t, dir, "padded.pem", padded, 0440)
	sum := sha256.Sum256(bytes.TrimSpace(certPEM))
	role := openBaoProjectionCertificateRole{CertificateFile: path, KeyFile: key, certificatePEMSHA256: hex.EncodeToString(sum[:])}
	if _, err := role.load(nil); err != nil {
		t.Fatal(err)
	}
	role.certificatePEMSHA256 = strings.Repeat("e", 64)
	if _, err := role.load(nil); err == nil {
		t.Fatal("accepted a different certificate")
	}
	role.certificatePEMSHA256 = ""
	if _, err := role.load(nil); err != nil {
		t.Fatalf("existing explicit configuration requires no readback receipt: %v", err)
	}
}

func TestOpenBaoProjectionJWKSCAHydratesExactPEM(t *testing.T) {
	caPath, _ := writeTLSFiles(t, protectedFixtureDir(t))
	ca, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	mount := protectedFixtureDir(t)
	generation := filepath.Join(mount, testGeneration)
	if err := os.Mkdir(generation, 0755); err != nil {
		t.Fatal(err)
	}
	const name = "kaname-jwks-ca.crt"
	systemPath := filepath.Join(mount, name)
	writeFile(t, generation, name, ca, 0440)
	link(t, testGeneration, filepath.Join(mount, "..data"))
	link(t, "..data/"+name, systemPath)
	pin := fmt.Sprintf("%x", sha256.Sum256(ca))
	input := vaultprojection.OpenBaoJWTProfile{JWKSCAPEMFile: systemPath, JWKSCAPEMSHA256: pin, RevisionDigest: "sha256:" + pin}
	profile := input
	if err := loadProjectionJWKSCA(&profile, systemPath); err != nil {
		t.Fatal(err)
	}
	inline := vaultprojection.OpenBaoJWTProfile{JWKSCAPEM: string(ca), RevisionDigest: input.RevisionDigest}
	got, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(inline)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("hydrated JWT profile changed the installed inline representation")
	}

	for _, tc := range []struct {
		name   string
		change func(*vaultprojection.OpenBaoJWTProfile)
	}{
		{"inline and file", func(p *vaultprojection.OpenBaoJWTProfile) { p.JWKSCAPEM = string(ca) }},
		{"no file", func(p *vaultprojection.OpenBaoJWTProfile) { p.JWKSCAPEMFile = "" }},
		{"no fingerprint", func(p *vaultprojection.OpenBaoJWTProfile) { p.JWKSCAPEMSHA256 = "" }},
		{"foreign file", func(p *vaultprojection.OpenBaoJWTProfile) { p.JWKSCAPEMFile = caPath }},
		{"different bytes", func(p *vaultprojection.OpenBaoJWTProfile) {
			p.JWKSCAPEMSHA256 = fmt.Sprintf("%x", sha256.Sum256(append(bytes.Clone(ca), '\n')))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := input
			tc.change(&profile)
			before := profile.JWKSCAPEM
			if err := loadProjectionJWKSCA(&profile, systemPath); err == nil || profile.JWKSCAPEM != before {
				t.Fatal("accepted an invalid projected JWKS CA")
			}
		})
	}
	if err := os.Remove(filepath.Join(generation, name)); err != nil {
		t.Fatal(err)
	}
	profile = input
	if err := loadProjectionJWKSCA(&profile, systemPath); err == nil {
		t.Fatal("accepted an absent projected JWKS CA")
	}
}

func TestOpenBaoProjectionReadbackRejectsOtherModeJWKSCA(t *testing.T) {
	for _, tc := range []struct {
		mode, foreignMode string
	}{
		{"proof", "reconcile"},
		{"reconcile", "proof"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			cfg, profile := projectionReadbackV2Fixture(tc.mode, "/projection/issuer.pem")
			cfg.Vault.OpenBao.JWKSCAPEMFile = "/run/iori/vault-projection-" + tc.foreignMode + "/kaname-jwks-ca.crt"
			cfg.Vault.OpenBao.JWKSCAPEMSHA256 = strings.Repeat("a", 64)
			writeProjectionReadback(t, &cfg, profile)
			if err := cfg.loadOpenBaoReadback(); err == nil || !strings.Contains(err.Error(), "requires the fixed projected file") {
				t.Fatalf("unexpected alternate mode file result: %v", err)
			}
		})
	}
}

func TestOpenBaoProjectionReadbackKeepsExplicitConfiguration(t *testing.T) {
	cfg, _ := projectionReadbackFixture("proof")
	cfg.Vault.OpenBaoReadbackSubjects = nil
	cfg.Vault.SubjectEntityIDs = map[string]string{"user:alice": "stored"}
	cfg.Vault.OpenBao.MountAccessor = "auth_jwt_explicit"
	before := maps.Clone(cfg.Vault.SubjectEntityIDs)
	if err := cfg.loadOpenBaoReadback(); err != nil || !maps.Equal(before, cfg.Vault.SubjectEntityIDs) ||
		cfg.Vault.OpenBao.MountAccessor != "auth_jwt_explicit" {
		t.Fatalf("explicit configuration changed: %v", err)
	}
}

func projectionReadbackFixture(mode string) (vaultProjectionOwnerConfig, openBaoProjectionReadback) {
	identity := func(n int) string {
		return fmt.Sprintf("10000000-0000-4000-8000-%012d", n)
	}
	role := func(mode, purpose string, n int) openBaoProjectionReadbackRole {
		name := "iori-projection-" + mode + "-" + purpose
		pin := strings.Repeat(fmt.Sprintf("%x", n), 64)
		return openBaoProjectionReadbackRole{Role: name, Policy: name, EntityID: identity(n),
			CertificatePEMSHA256: &pin}
	}
	cfg := vaultProjectionOwnerConfig{InstallationID: "iori-test", Vault: projectionOwnerVault{
		Origin: "https://openbao.example:8200", KVMount: "kv",
		OpenBao:                 &vaultprojection.OpenBaoJWTProfile{AuthMount: "iori-kind", Role: "kaname", RevisionDigest: "sha256:" + strings.Repeat("a", 64)},
		OpenBaoReadbackSubjects: []string{"user:alice", "service_account:app"},
	}}
	if mode == "proof" {
		cfg.Proof = &projectionOwnerProof{}
	}
	jwt := cfg.Vault.OpenBao
	cfg.Vault.ProfileDigest = vaultkv.OpenBaoProfileDigest(cfg.projectionConfig().Endpoint, jwt.AuthMount, jwt.Role, jwt.RevisionDigest)
	profile := openBaoProjectionReadback{
		Version: 1, AuthMount: openBaoProjectionReadbackMount, ServerSPKISHA256: strings.Repeat("b", 64),
		InstallationID: cfg.InstallationID, ProfileDigest: cfg.Vault.ProfileDigest, JWTMountAccessor: "auth_jwt_installed",
		JWTWorkloadMountAccessor: "auth_jwt_workload",
		Subjects:                 map[string]openBaoProjectionReadbackSubject{},
		Workloads: map[string]openBaoProjectionReadbackWorkload{
			"proof":     {Metadata: role("proof", "metadata", 1), ProfileRead: role("proof", "profile", 2)},
			"reconcile": {Metadata: role("reconcile", "metadata", 3), ProfileRead: role("reconcile", "profile", 4)},
		},
	}
	for n, subject := range cfg.Vault.OpenBaoReadbackSubjects {
		_, sub, _ := strings.Cut(subject, ":")
		key := vaultprojection.ProjectionKey{InstallationID: cfg.InstallationID, ProfileDigest: cfg.Vault.ProfileDigest, SubjectID: subject}
		profile.Subjects[subject] = openBaoProjectionReadbackSubject{JWTSub: sub, Policy: vaultprojection.PolicyName(key),
			EntityID: identity(5 + 2*n), AliasID: identity(6 + 2*n)}
	}
	workload := profile.Workloads[mode]
	cfg.Vault.OpenBaoCertificateAuth = &openBaoProjectionCertificateAuth{
		Metadata:    openBaoProjectionCertificateRole{Role: workload.Metadata.Role, Policy: workload.Metadata.Policy},
		ProfileRead: openBaoProjectionCertificateRole{Role: workload.ProfileRead.Role, Policy: workload.ProfileRead.Policy},
	}
	return cfg, profile
}

func projectionReadbackV2Fixture(mode, issuerFile string) (vaultProjectionOwnerConfig, openBaoProjectionReadback) {
	cfg, profile := projectionReadbackFixture(mode)
	profile.Version = 2
	cfg.Vault.OpenBaoCertificateAuth.IssuerCAFile = &issuerFile
	for mode, workload := range profile.Workloads {
		workload.Metadata.CertificateSPKISHA256, workload.Metadata.CertificatePEMSHA256 =
			workload.Metadata.CertificatePEMSHA256, nil
		workload.ProfileRead.CertificateSPKISHA256, workload.ProfileRead.CertificatePEMSHA256 =
			workload.ProfileRead.CertificatePEMSHA256, nil
		profile.Workloads[mode] = workload
	}
	return cfg, profile
}

func writeProjectionReadback(t *testing.T, cfg *vaultProjectionOwnerConfig, profile openBaoProjectionReadback) {
	t.Helper()
	raw, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Vault.OpenBaoReadbackFile = writeFile(t, protectedFixtureDir(t), "profile.json", raw, 0440)
}
