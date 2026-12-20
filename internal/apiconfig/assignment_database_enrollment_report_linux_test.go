//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

func TestAssignmentDatabaseEnrollmentReportReloadsProjection(t *testing.T) {
	dir := protectedFixtureDir(t)
	const installation = "iori-mvp"
	scope := newDatabaseEnrollmentReportReadback(t).Receipt.Scope
	scope.InstallationID = installation
	const generation = "8d78bbfb-2615-4845-a8cf-6adf471efa01"
	checks := 0
	r := assignmentDatabaseEnrollmentReportReader{
		installation: installation,
		projection:   kindidentity.DatabaseOfferReadConfig{OpenBaoOrigin: "https://127.0.0.1:1", OpenBaoCAFile: filepath.Join(dir, "ca.pem")},
		client:       MTLS{CertificateFile: filepath.Join(dir, "controller.crt"), KeyFile: filepath.Join(dir, "controller.key")},
		profileFile:  filepath.Join(dir, "openbao-profile.json"), issuerFile: filepath.Join(dir, "d5-binding-client.ca.crt"),
		confirm: func(_ context.Context, got dborderowner.Scope, revision string) (kindidentity.DatabaseEnrollmentConfirmation, error) {
			if got != scope || revision != generation {
				t.Fatal("reader confirmed a different enrollment")
			}
			checks++
			return kindidentity.DatabaseEnrollmentConfirmation{}, dborderowner.ErrDenied
		},
	}
	for _, name := range []string{"ca.pem", "controller.crt", "controller.key", "openbao-profile.json", "d5-binding-client.ca.crt"} {
		link(t, "..data/"+name, filepath.Join(dir, name))
	}
	for i, version := range []string{testGeneration, "..2026_12_04_04_05_07.139125793"} {
		material := filepath.Join(dir, version)
		if err := os.Mkdir(material, 0700); err != nil {
			t.Fatal(err)
		}
		ca, key := writeTLSFiles(t, material)
		serial := int64(10 + i)
		effectTestCertificate(t, material, ca, key, "controller", managedControllerURI, x509.ExtKeyUsageClientAuth, serial)
		issuer := newProjectionTestCA(t, "D5 enrollment fixture", 20+serial, time.Now(), nil).pem
		writeFile(t, material, "d5-binding-client.ca.crt", issuer, 0440)
		pin := sha256.Sum256([]byte(version))
		_, profile := projectionReadbackV2Fixture("proof", "")
		profile.InstallationID = installation
		profile.ServerSPKISHA256 = hex.EncodeToString(pin[:])
		clear(profile.Subjects)
		writeFile(t, material, "openbao-profile.json", directoryWireJSON(t, struct {
			openBaoProjectionReadback
			HumanTokenPolicies map[string]string `json:"humanTokenPolicies"`
		}{profile, map[string]string{"clientId": "oic-0123456789abcdefg", "installationId": installation}}), 0440)
		link(t, version, filepath.Join(dir, "..data_tmp"))
		if err := os.Rename(filepath.Join(dir, "..data_tmp"), filepath.Join(dir, "..data")); err != nil {
			t.Fatal(err)
		}
		cfg, err := r.load()
		if err != nil {
			t.Fatal(err)
		}
		root, err := LoadRoots(ca)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.OpenBao.ServerSPKISHA256 != pin || !cfg.OpenBao.RootCAs.Equal(root) ||
			cfg.OpenBao.ClientCertificate.Leaf.SerialNumber.Int64() != serial || cfg.TrustAnchors["d5-binding-client.ca.crt"] != string(issuer) {
			t.Fatal("reader did not load the current OpenBao profile, CA bundle and controller key pair")
		}
		if _, err := r.observe(t.Context(), scope, generation); !errors.Is(err, dborderowner.ErrUnavailable) || checks != i*2+1 {
			t.Fatalf("reader did not require fresh assignment and WAL confirmation: %v", err)
		}
		kubernetes := r
		kubernetes.version, kubernetes.client, kubernetes.issuerFile = kindidentity.DatabaseEnrollmentKubernetesVersion, MTLS{}, ""
		if _, err := kubernetes.observe(t.Context(), scope, generation); !errors.Is(err, dborderowner.ErrUnavailable) || checks != i*2+2 {
			t.Fatalf("Kubernetes reader failed to reach the assignment check without a D5 certificate: %v", err)
		}
		if login, err := kubernetes.login(); err != nil || login.ServerSPKISHA256 != pin {
			t.Fatalf("Kubernetes reader failed to refresh the installation pin: %v", err)
		}
		kubernetes.version = 3
		if _, err := kubernetes.observe(t.Context(), scope, generation); !errors.Is(err, dborderowner.ErrDenied) || checks != i*2+2 {
			t.Fatal("unknown enrollment version selected a reader")
		}
		for _, invalid := range []struct {
			uri   string
			usage x509.ExtKeyUsage
		}{
			{managedControllerURI + "-other", x509.ExtKeyUsageClientAuth},
			{managedControllerURI, x509.ExtKeyUsageServerAuth},
		} {
			effectTestCertificate(t, material, ca, key, "controller", invalid.uri, invalid.usage, serial+30)
			if _, err := r.load(); !errors.Is(err, dborderowner.ErrUnavailable) {
				t.Fatalf("reader accepted another controller identity or purpose: %v", err)
			}
		}
	}
}
