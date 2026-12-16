//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/registry"
)

func TestOpenRegistryOwnerScopeProfiles(t *testing.T) {
	directory := protectedFixtureDir(t)
	certificate, key := writeTLSFiles(t, directory)
	project := registryOwnerProject{AccountID: "account", ProjectID: "project", ProfileID: "default", Repositories: []string{"team/image"}}
	for _, test := range []struct {
		name        string
		empty       bool
		application any
		projects    []registryOwnerProject
		wantErr     string
	}{
		{name: "empty owner", empty: true},
		{name: "project owner", projects: []registryOwnerProject{project}},
		{name: "application owner", application: "default"},
		{name: "application and project owner", application: "default", projects: []registryOwnerProject{project}},
		{name: "missing scopes", wantErr: "explicit emptyScopes"},
		{name: "conflicting empty mode", empty: true, projects: []registryOwnerProject{project}, wantErr: "explicit emptyScopes"},
		{name: "conflicting empty and application profile", empty: true, application: "default", wantErr: "explicit emptyScopes"},
		{name: "unknown application profile", application: "other", wantErr: "known platform profile"},
		{name: "non-string application profile", application: 10, wantErr: "applicationProfileId has an invalid JSON type"},
		{name: "duplicate project", projects: []registryOwnerProject{project, project}, wantErr: "unique project scopes"},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := map[string]any{
				"version": 1, "installationId": "installation", "registryId": "registry",
				"callerUri": "spiffe://iam.test/installation/iori-api", "timeout": "2s",
				"listen":   ControllerListener{Address: ":8443", CertificateFile: certificate, KeyFile: key, ClientCAFile: certificate},
				"upstream": registryOwnerUpstream{Origin: "https://registry.example", CAFile: certificate},
				"profiles": map[string]any{"default": map[string]any{"platforms": []string{"linux/amd64"}}},
			}
			if test.empty {
				input["emptyScopes"] = true
			}
			if test.application != nil {
				input["applicationProfileId"] = test.application
			}
			if test.projects != nil {
				input["projectScopes"] = test.projects
			}
			raw, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			server, closeOwner, err := OpenRegistryOwner(writeFile(t, directory, "owner.json", raw, 0600))
			if closeOwner != nil {
				defer closeOwner()
			}
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("manifest owner error = %v, want %q", err, test.wantErr)
				}
				return
			}
			if err != nil || server.Handler == nil || server.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert {
				t.Fatalf("manifest owner did not open with verified client TLS: %v", err)
			}
		})
	}
}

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
