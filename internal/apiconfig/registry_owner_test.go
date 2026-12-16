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
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/registry"
)

func TestRegistryUpstreamReadsRotatedProjectedBearerToken(t *testing.T) {
	dir := protectedFixtureDir(t)
	mount := filepath.Join(dir, "registry")
	if err := os.Mkdir(mount, 0700); err != nil {
		t.Fatal(err)
	}
	const filename = "zot-registry-token"
	link(t, "..data/"+filename, filepath.Join(mount, filename))
	rotate := func(generation, token string) {
		t.Helper()
		if err := os.Mkdir(filepath.Join(mount, generation), 0700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(mount, generation), filename, []byte(token), 0400)
		next := filepath.Join(mount, "..data_tmp")
		link(t, generation, next)
		if err := os.Rename(next, filepath.Join(mount, "..data")); err != nil {
			t.Fatal(err)
		}
	}
	rotate(testGeneration, "header.initial.signature")

	observed := make(chan string, 3)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observed <- r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":[{"code":"MANIFEST_UNKNOWN"}]}`))
	}))
	defer server.Close()
	ca := writeFile(t, dir, "zot-ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600)
	upstream := registryOwnerUpstream{Origin: server.URL, CAFile: ca, BearerTokenFile: filepath.Join(mount, filename)}
	backend, err := upstream.open(time.Second, filepath.Join(mount, "kube-token"))
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	ref := backend.Host() + "/tenant/app@sha256:" + strings.Repeat("a", 64)
	read := func(expected string) {
		t.Helper()
		if _, err := backend.ReadLaunchImage(t.Context(), ref, "linux/amd64"); !errors.Is(err, registry.ErrInvalidLaunch) {
			t.Fatalf("OCI read returned %v", err)
		}
		select {
		case received := <-observed:
			if received != "Bearer "+expected {
				t.Fatal("OCI request did not use the current JWT")
			}
		default:
			t.Fatal("OCI upstream did not receive the request")
		}
	}
	read("header.initial.signature")
	rotate("..2026_12_04_04_05_07.139125793", "header.rotated.signature")
	read("header.rotated.signature")
	if err := os.Remove(filepath.Join(mount, "..data")); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.ReadLaunchImage(t.Context(), ref, "linux/amd64"); !errors.Is(err, registry.ErrUnavailable) || len(observed) != 0 {
		t.Fatal("OCI read used a stale JWT after the projection became unreadable")
	}
}

func TestRegistryUpstreamRejectsMixedAndOverlappingBearerMaterials(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca := writeFile(t, dir, "ca.crt", []byte("fixture-ca"), 0600)
	alias := filepath.Join(dir, "alias-token")
	link(t, ca, alias)
	for _, tt := range []struct {
		name, token, username, password, other, want string
	}{
		{name: "relative path", token: "token", want: "valid projected bearer token path"},
		{name: "unclean path", token: dir + "/subdir/../token", want: "valid projected bearer token path"},
		{name: "projection control link", token: filepath.Join(dir, "..data"), want: "valid projected bearer token path"},
		{name: "same CA path", token: ca, want: "separate projected bearer token file"},
		{name: "same CA file", token: alias, want: "separate projected bearer token file"},
		{name: "shared Kubernetes credential", token: dir + "/kube-token", other: dir + "/kube-token", want: "separate projected bearer token file"},
		{name: "trusted attestations directory", token: dir + "/attest/token", other: dir + "/attest", want: "separate projected bearer token file"},
		{name: "mixed auth", token: dir + "/token", username: "reader", password: dir + "/password", want: "single authentication method"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			upstream := registryOwnerUpstream{CAFile: ca, BearerTokenFile: tt.token, Username: tt.username, PasswordFile: tt.password}
			if err := upstream.validateBearerMaterial(tt.other); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("credential validation returned %v, want %q", err, tt.want)
			}
		})
	}
}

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
