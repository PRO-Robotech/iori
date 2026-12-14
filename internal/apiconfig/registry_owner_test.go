//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/registry"
)

func TestRegistryOwnerLoadsReadOnlyAttestationSource(t *testing.T) {
	directory := protectedFixtureDir(t)
	write := func(name string, content []byte) string {
		t.Helper()
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, content, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const repository = "registry.example/team/catalog"
	digest := "sha256:" + strings.Repeat("a", 64)
	filename := sha256.Sum256([]byte(repository + "@" + digest))
	proof := []byte("detached envelope bytes")
	write(hex.EncodeToString(filename[:])+".dsse.json", proof)
	key, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parameters := []byte(`{"target":"catalog"}`)
	parametersPath := write("parameters.json", parameters)
	raw, err := json.Marshal(map[string]any{
		"policyId": "builds", "policyRevision": "p1", "sourceUri": "git+https://git.example/team/catalog.git",
		"builderId": "https://ci.example/builders/catalog", "buildType": "https://ci.example/build-types/oci/v1",
		"keyId": "ci-v1", "publicKeyFile": write("ci.pub", key), "publicKeySha256": fmt.Sprintf("%x", sha256.Sum256(key)),
		"externalParametersFile": parametersPath, "externalParametersSha256": fmt.Sprintf("%x", sha256.Sum256(parameters)),
		"usableFor": "3s", "requirePlatformAttestations": true, "attestationDir": directory,
	})
	if err != nil {
		t.Fatal(err)
	}
	var config registryOwnerAttestation
	if err := decodeStrictJSON(raw, &config, "test attestation configuration"); err != nil {
		t.Fatal(err)
	}
	installed, err := config.load()
	if err != nil || !installed.RequirePlatformAttestations || string(installed.ExternalParameters) != `{"target":"catalog"}` {
		t.Fatalf("trusted-build configuration did not load: %v", err)
	}
	if _, err := registry.NewAttestationVerifier(installed.AttestationPolicy); err != nil {
		t.Fatal(err)
	}
	got, err := installed.ReadEnvelope(t.Context(), repository, digest)
	if err != nil || string(got) != string(proof) {
		t.Fatalf("expected the precise detached evidence file: %v", err)
	}
	if _, err := installed.ReadEnvelope(t.Context(), "registry.example/team/other", digest); err == nil {
		t.Fatal("another repository resolved the same evidence file")
	}
	if err := os.WriteFile(parametersPath, []byte(`{"target":"other"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.load(); err == nil {
		t.Fatal("policy loaded a different revision of its build parameters")
	}
	write("parameters.json", parameters)
	config.PublicKeySHA256 = ""
	if _, err := config.load(); err == nil {
		t.Fatal("policy loaded an unpinned public key")
	}
	config.PublicKeySHA256 = fmt.Sprintf("%x", sha256.Sum256(key))
	config.RequirePlatformAttestations = nil
	if _, err := config.load(); err == nil {
		t.Fatal("omitting the platform evidence policy was accepted")
	}
}
