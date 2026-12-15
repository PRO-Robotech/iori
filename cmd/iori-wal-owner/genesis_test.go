// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestGenesisCLIValidatesArgumentsAndHidesConfiguration(t *testing.T) {
	secret := "secret-value-that-must-stay-in-the-file"
	bad := writeGenesisFixture(t, []byte(`{"unknown":"`+secret+`"}`))
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"genesis", "--help"}, 0},
		{[]string{"genesis"}, 2},
		{[]string{"genesis", "--config", bad, "extra"}, 2},
		{[]string{"genesis", "--config", bad}, 1},
	} {
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), tc.args, &stdout, &stderr)
		if code != tc.code || strings.Contains(stdout.String()+stderr.String(), secret) {
			t.Fatalf("run status %d, want %d, or output included configuration", code, tc.code)
		}
		switch code {
		case 0:
			if strings.TrimSpace(stdout.String()) != genesisUsage || stderr.Len() != 0 {
				t.Fatal("genesis help must use only stdout")
			}
		case 1:
			if stdout.Len() != 0 || strings.TrimSpace(stderr.String()) != "WAL genesis configuration is invalid" {
				t.Fatal("invalid genesis configuration must return a redacted diagnostic")
			}
		case 2:
			if stdout.Len() != 0 || strings.TrimSpace(stderr.String()) != genesisUsage {
				t.Fatal("invalid genesis arguments must return usage on stderr")
			}
		}
	}
}

func TestGenesisIntakeBindsProxyOwnerToFreshReceipt(t *testing.T) {
	const core = `{"admission":"iori-mvp","admissionResourceVersion":"7829","admissionUid":"a53cafb7-fcac-42c6-8f8d-6e18bff46c32","cluster":"iori-postgres","installationId":"test","namespace":"prt-iori","nonce":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","ownerWorkload":"iori-proxy","profile":"kind-single-node","version":1}`
	withIdentity := func(raw string) []byte {
		return []byte(strings.TrimSuffix(raw, "}") + `,"identity":"` + genesisDigest([]byte(raw)) + `"}`)
	}
	data := withIdentity(core)
	config := genesisConfig{Namespace: "prt-iori", Cluster: "iori-postgres", Admission: "iori-mvp",
		InstallationID: "test", NodeName: "kind-control-plane", OwnerWorkload: kubeobserve.KindWALGenesisProxy,
		IntakeFile: writeGenesisFixture(t, data)}
	intake, err := config.pinnedIntake()
	if err != nil || intake.OwnerWorkload != kubeobserve.KindWALGenesisProxy || intake.Identity != genesisDigest([]byte(core)) {
		t.Fatalf("proxy intake was not bound: %v", err)
	}
	legacy := config
	legacy.OwnerWorkload = ""
	if _, err := legacy.pinnedIntake(); err == nil {
		t.Fatal("the old standalone owner accepted the proxy receipt")
	}
	for _, tampered := range [][]byte{
		[]byte(strings.Replace(string(data), "iori-proxy", "unrelated", 1)),
		withIdentity(strings.Replace(core, "iori-proxy", "unrelated", 1)),
		[]byte(strings.Replace(string(data), `"namespace":"prt-iori"`, `"namespace":"foreign"`, 1)),
	} {
		config.IntakeFile = writeGenesisFixture(t, tampered)
		if _, err := config.pinnedIntake(); err == nil {
			t.Fatal("accepted an invalid proxy genesis intake")
		}
	}
}

func TestGenesisIntakeRequiresExactKindInstallAndHelmDigest(t *testing.T) {
	// Helm's toJson hashes the sorted intake members before adding identity.
	core := `{"admission":"iori-mvp","admissionResourceVersion":"7829","admissionUid":"a53cafb7-fcac-42c6-8f8d-6e18bff46c32","cluster":"iori-postgres","installationId":"test","namespace":"prt-iori","nonce":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","profile":"kind-single-node","version":1}`
	data := []byte(strings.TrimSuffix(core, "}") + `,"identity":"` + genesisDigest([]byte(core)) + `"}`)
	const nonce = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	config := genesisConfig{Namespace: "prt-iori", Cluster: "iori-postgres", Admission: "iori-mvp", InstallationID: "test", NodeName: "kind-control-plane"}
	config.IntakeFile = writeGenesisFixture(t, data)
	intake, err := config.pinnedIntake()
	if err != nil || intake.Nonce != nonce || intake.record().ResourceVersion != "7829" {
		t.Fatalf("intake did not bind the mounted record: %v", err)
	}

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"production profile", bytes.Replace(data, []byte("kind-single-node"), []byte("production"), 1)},
		{"wrong installation", bytes.Replace(data, []byte(`"test"`), []byte(`"foreign"`), 1)},
		{"changed revision", bytes.Replace(data, []byte(`"7829"`), []byte(`"7830"`), 1)},
		{"duplicate key", []byte(strings.TrimSuffix(string(data), "}") + `,"version":1}`)},
		{"case alias", bytes.Replace(data, []byte(`"namespace"`), []byte(`"Namespace"`), 1)},
		{"unknown property", []byte(strings.TrimSuffix(string(data), "}") + `,"unknown":true}`)},
		{"trailing object", []byte(string(data) + ` {}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config.IntakeFile = writeGenesisFixture(t, tc.data)
			if _, err := config.pinnedIntake(); err == nil {
				t.Fatal("accepted an invalid genesis intake")
			}
		})
	}
	installed := genesisIntake{genesisIntakeData: intake.genesisIntakeData, Identity: intake.Identity}
	installed.Namespace = "wrong-ns"
	raw, err := json.Marshal(installed)
	if err != nil {
		t.Fatal(err)
	}
	config.IntakeFile = writeGenesisFixture(t, raw)
	if _, err := config.pinnedIntake(); err == nil {
		t.Fatal("accepted a foreign namespace")
	}
}

func writeGenesisFixture(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wal-genesis.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
