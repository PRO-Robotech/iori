//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"maps"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIClientBindingFilesUseConfirmedProjections(t *testing.T) {
	const primary = "oic-00000000000000000"
	const vault = "oic-00000000000000001"
	dir := protectedFixtureDir(t)
	files := CLIClientBindingFiles{
		PrimaryClientIDFile: writeFile(t, dir, "primary-id", []byte(primary), 0440),
		VaultClientIDFile:   writeFile(t, dir, "vault-id", []byte(vault), 0440),
	}
	ciBindings := map[string]string{"ci-main": "ci-vault"}
	admission := KanameAdmission{ServiceAccountClients: map[string]string{"ci-vault": "service-account"}}
	installed, err := files.bind(&admission, ciBindings)
	if err != nil || admission.PortalClientID != vault || !maps.Equal(installed, map[string]string{primary: vault, "ci-main": "ci-vault"}) ||
		!maps.Equal(ciBindings, map[string]string{"ci-main": "ci-vault"}) {
		t.Fatalf("binding did not preserve the independent CI mapping: %v", err)
	}
	var explicit *CLIClientBindingFiles
	legacy, err := explicit.bind(&admission, ciBindings)
	if err != nil || !maps.Equal(legacy, ciBindings) || admission.PortalClientID != vault {
		t.Fatal("explicit profile no longer uses its configured clients")
	}
	sameID := writeFile(t, dir, "duplicate-id", []byte(primary), 0440)
	malformed := writeFile(t, dir, "invalid-id", []byte(vault+"\n"), 0440)
	for _, test := range []struct {
		name      string
		vaultFile string
		admission KanameAdmission
		bindings  map[string]string
	}{
		{name: "same file", vaultFile: files.PrimaryClientIDFile},
		{name: "same ID", vaultFile: sameID},
		{name: "missing projection", vaultFile: filepath.Join(dir, "missing")},
		{name: "malformed projection", vaultFile: malformed},
		{name: "competing literal", admission: KanameAdmission{PortalClientID: vault}},
		{name: "overlaps CI admission", admission: KanameAdmission{ServiceAccountClients: map[string]string{vault: "service-account"}}},
		{name: "overlaps explicit binding", bindings: map[string]string{"ci-main": vault}},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := files
			if test.vaultFile != "" {
				cfg.VaultClientIDFile = test.vaultFile
			}
			admission := test.admission
			if got, err := cfg.bind(&admission, test.bindings); err == nil || got != nil || admission.PortalClientID != test.admission.PortalClientID {
				t.Fatal("rejected projected binding changed the admission")
			}
		})
	}
}

func TestAwaitPortalEnrollmentProjection(t *testing.T) {
	const client = "oic-00000000000000000"
	dir := protectedFixtureDir(t)
	match := writeFile(t, dir, "confirmed", []byte(client), 0440)
	if err := awaitPortalEnrollmentProjection(t.Context(), match, client); err != nil {
		t.Fatal(err)
	}
	wrong := writeFile(t, dir, "different", []byte("oic-00000000000000001"), 0440)
	if err := awaitPortalEnrollmentProjection(t.Context(), wrong, client); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("accepted a different valid projection: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := awaitPortalEnrollmentProjection(ctx, filepath.Join(dir, "missing"), client); err == nil || !strings.Contains(err.Error(), "did not reach") {
		t.Fatalf("canceled wait accepted a missing projection: %v", err)
	}
}
