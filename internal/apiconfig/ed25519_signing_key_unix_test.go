//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

func TestEd25519SigningKeyFileFormats(t *testing.T) {
	seed := bytes.Repeat([]byte{13}, ed25519.SeedSize)
	private := ed25519.NewKeyFromSeed(seed)
	for _, tc := range []struct {
		name       string
		material   []byte
		allowPKCS8 bool
	}{
		{"legacy raw seed", seed, false},
		{"raw seed in PEM-enabled profile", seed, true},
		{"cert-manager PKCS8", signingKeyPEM(t, private), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, protectedFixtureDir(t), "tls.key", tc.material, 0400)
			got, err := loadEd25519SigningKey(path, tc.allowPKCS8)
			if err != nil || !private.Equal(got) {
				t.Fatalf("could not load the expected signing key: %v", err)
			}
		})
	}
}

func TestEd25519SigningKeyRejectsMalformedInput(t *testing.T) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{13}, ed25519.SeedSize))
	certManagerPEM := signingKeyPEM(t, private)
	block, _ := pem.Decode(certManagerPEM)
	wrongAlgorithm, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{14}, ed25519.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		material []byte
	}{
		{"unwrapped DER", block.Bytes},
		{"wrong algorithm", signingKeyPEM(t, wrongAlgorithm)},
		{"wrong PEM type", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})},
		{"PEM headers", pem.EncodeToMemory(&pem.Block{Type: block.Type, Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: block.Bytes})},
		{"trailing DER", pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: append(bytes.Clone(block.Bytes), 0)})},
		{"extra PEM block", bytes.Join([][]byte{certManagerPEM, certManagerPEM}, nil)},
		{"leading text", append([]byte("unexpected\n"), certManagerPEM...)},
		{"malformed leading block", append([]byte("-----BEGIN PRIVATE KEY-----\nbroken\n"), certManagerPEM...)},
		{"trailing text", append(bytes.Clone(certManagerPEM), []byte("unexpected\n")...)},
		{"oversize file", bytes.Repeat([]byte{' '}, maxPrivateKeySize+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, protectedFixtureDir(t), "tls.key", tc.material, 0400)
			if got, err := loadEd25519SigningKey(path, true); err == nil || got != nil {
				t.Fatal("invalid material loaded as an Ed25519 private key")
			}
		})
	}
}

func TestEd25519SigningKeyProjectedFileRemainsProtected(t *testing.T) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{13}, ed25519.SeedSize))
	material := signingKeyPEM(t, private)
	mount := protectedFixtureDir(t)
	generation := filepath.Join(mount, testGeneration)
	if err := os.Mkdir(generation, 0700); err != nil {
		t.Fatal(err)
	}
	link(t, testGeneration, filepath.Join(mount, "..data"))
	path := filepath.Join(mount, "tls.key")
	link(t, "..data/tls.key", path)
	keyFile := writeFile(t, generation, "tls.key", material, 0400)
	if got, err := loadEd25519SigningKey(path, true); err != nil || !private.Equal(got) {
		t.Fatalf("protected Kubernetes projection was rejected: %v", err)
	}
	if err := os.Chmod(keyFile, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadEd25519SigningKey(path, true); err == nil {
		t.Fatal("world-readable projected private key was accepted")
	}
	direct := writeFile(t, protectedFixtureDir(t), "other.key", material, 0400)
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	link(t, direct, keyFile)
	if _, err := loadEd25519SigningKey(path, true); err == nil {
		t.Fatal("projected private key escaped through a symlink")
	}
}

func TestWorkloadFencePKCS8SignerRequiresMatchingPin(t *testing.T) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{13}, ed25519.SeedSize))
	path := writeFile(t, protectedFixtureDir(t), "tls.key", signingKeyPEM(t, private), 0400)
	signing := effectSigner{Issuer: "workload-owner", KeyID: "v1", SeedFile: path}
	scope := FenceScope{Kind: "workloads", TargetID: "workload-a", Mechanism: "fenced_at_owner"}
	proofs := AssignmentProof{Keys: []ProofKey[FenceScope]{{Issuer: signing.Issuer, KeyID: signing.KeyID,
		PublicKey: base64.RawURLEncoding.EncodeToString(private.Public().(ed25519.PublicKey)), Scopes: []FenceScope{scope}}}}
	if got, err := loadEffectProofKey(proofs, signing, scope, "workload"); err != nil || !private.Equal(got) {
		t.Fatalf("matching workload signer was not loaded: %v", err)
	}
	proofs.Keys[0].PublicKey = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
	if _, err := loadEffectProofKey(proofs, signing, scope, "workload"); err == nil {
		t.Fatal("workload signer was accepted with a different verification pin")
	}
	proofs.Keys[0].PublicKey = base64.RawURLEncoding.EncodeToString(private.Public().(ed25519.PublicKey))
	for _, kind := range []string{"jobs", "routes"} {
		scope.Kind = kind
		proofs.Keys[0].Scopes = []FenceScope{scope}
		if _, err := loadEffectProofKey(proofs, signing, scope, kind); err == nil {
			t.Fatalf("%s fence unexpectedly accepted a PKCS#8 key", kind)
		}
	}
}

func TestVaultProjectionActorProofLoadsPKCS8Signer(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	client := effectTestCertificate(t, dir, ca, caKey, "actor", apiruntime.WorkloadObservationCaller, x509.ExtKeyUsageClientAuth, 745)
	cfg := vaultProjectionOwnerConfig{Version: 1, InstallationID: "iori-mvp", Timeout: Duration(time.Second),
		Authority: ReadOwner{Origin: cnpgKindWriterFenceOrigin, PeerURI: cnpgKindWriterFenceServer, TLS: client},
		Vault: projectionOwnerVault{Origin: databaseOpenBaoOrigin, KVMount: "iori-kv", ProfileDigest: "sha256:" + strings.Repeat("e", 64),
			OpenBao: &vaultprojection.OpenBaoJWTProfile{Issuer: "https://kaname.example"}}}
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{13}, ed25519.SeedSize))
	path := writeFile(t, protectedFixtureDir(t), "tls.key", signingKeyPEM(t, private), 0400)
	cfg.Proof = &projectionOwnerProof{ControllerObservation: true,
		Audience: "vault-projection", Callers: []string{"spiffe://site.test/api-to-projection"},
		SigningKey: VaultMetadataKey{Issuer: "projection-owner", KeyID: "v1", SeedFile: path},
	}
	if err := cfg.loadControllerProofAudience(); err != nil {
		t.Fatal(err)
	}
	transport, err := loadWorkloadOwnerTransport(cfg.Authority, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := cfg.openProofReader(&splitTestJournal{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if handler, err := cfg.openActorProof(reader, transport, nil); err != nil || handler == nil {
		t.Fatalf("could not open the projection proof handler with PKCS#8: %v", err)
	}
}

func signingKeyPEM(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}
