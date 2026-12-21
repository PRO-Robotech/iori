//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOnlyOneAdapterModeStarts(t *testing.T) {
	t.Setenv("RELEASE_NAMESPACE", "fixture")
	t.Setenv("RELEASE_NAME", "fixture")
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfg, []byte(`{"unknown":"forbidden"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"choose a mode", nil, 2, usage},
		{"proxy cannot run WAL controller", []string{"proxy", "--config", cfg, "--wal-controller"}, 2, "proxy --config PATH"},
		{"proxy cannot open database ingress", []string{"proxy", "--config", cfg, "--wal-clients"}, 2, "proxy --config PATH"},
		{"proxy cannot run combined WAL", []string{"proxy", "--config", cfg, "--wal-controller", "--wal-clients"}, 2, "proxy --config PATH"},
		{"WAL API cannot run controller", []string{"postgres-wal", "--config", cfg, "--wal-controller"}, 2, "postgres-wal --config PATH"},
		{"controller has a separate executable", []string{"kind-controller"}, 2, usage},
		{"CNPG cut requires config", []string{"cnpg-audit-cut"}, 2, "cnpg-audit-cut --config PATH"},
		{"CNPG cut usage", []string{"cnpg-audit-cut", "--help"}, 0, "cnpg-audit-cut --config PATH"},
		{"CNPG cut rejects unknown input", []string{"cnpg-audit-cut", "--config", cfg}, 1, "CNPG native audit authority has an unknown JSON property"},
		{"OpenBao projection requires config", []string{"openbao-audit-projection"}, 2, "openbao-audit-projection --config PATH"},
		{"OpenBao projection usage", []string{"openbao-audit-projection", "--help"}, 0, "openbao-audit-projection --config PATH"},
		{"OpenBao projection rejects unknown input", []string{"openbao-audit-projection", "--config", cfg}, 1, "OpenBao native audit projection has an unknown JSON property"},
		{"gateway rejects alternate routes", []string{"public-gateway", "endpoint"}, 2, usage},
		{"gateway preparation retired", []string{"prepare-gateway", "https://10.96.0.1:443"}, 2, usage},
		{"standalone lease enrollment retired", []string{"openbao-binding-enrollment", "--config", cfg}, 2, usage},
		{"gateway OAuth writer retired", []string{"gateway-oauth"}, 2, usage},
		{"standalone portal enrollment retired", []string{"portal-enroll", "--config", cfg}, 2, usage},
		{"standalone controller enrollment retired", []string{"controller-enroll", "--config", cfg}, 2, usage},
		{"Kaname publication receipt claim retired", []string{"kaname-publication-receipt", "claim"}, 2, usage},
		{"Kaname publication receipt seal retired", []string{"kaname-publication-receipt", "seal"}, 2, usage},
		{"Kaname Goose wrapper retired", []string{"kaname-migrate"}, 2, usage},
		{"Kaname database publication wrapper retired", []string{"kaname-publication-database", "prepare"}, 2, usage},
		{"Kaname catalog subprocess retired", []string{"kaname-publication-catalog", "publish"}, 2, usage},
		{"Kaname service wrapper retired", []string{"kaname-serve", "serve"}, 2, usage},
		{"Kaname hook installation retired", []string{"install-kaname-hook"}, 2, usage},
		{"vault enrollment Job wait retired", []string{"wait-openbao-vault-enrollment"}, 2, usage},
		{"OpenBao authorization Job writer retired", []string{"openbao-authorization-controller"}, 2, usage},
		{"D5 key initializer retired", []string{"initialize-d5-lease-key", "installation", "release", "pin", "https://10.96.0.1:443"}, 2, "usage: iori-adapter"},
		{"help", []string{"--help"}, 0, usage},
		{"removed observation query", []string{"observation-query"}, 2, usage},
		{"removed observation collector", []string{"observation-collector"}, 2, usage},
		{"admission sync removed", []string{"kind-admission-cert", "sync"}, 2, usage},
		{"admission readiness removed", []string{"kind-admission-cert", "ready"}, 2, usage},
		{"controller flags", []string{"openbao-platform-controller", "--config", cfg}, 2, "usage: iori-adapter openbao-platform-controller"},
		{"retired certificate verifier", []string{"verify-bao-certificates", "prt-openbao"}, 2, "usage:"},
		{"retired launcher publisher", []string{"kind-publisher", "--config", cfg}, 2, usage},
		{"retired bootstrap verifier", []string{"kind-key-projection", "--config", "/tmp/unused"}, 2, "usage:"},
		{"platform key initializer retired", []string{"initialize-platform-keys", "prt-iori"}, 2, "usage: iori-adapter"},
		{"standalone consumer check retired", []string{"wait-platform-key-consumer", "prt-iori"}, 2, "usage: iori-adapter"},
		{"proxy", []string{"proxy", "--config", cfg}, 1, "proxy configuration has an unknown JSON property"},
		{"registry", []string{"registry", "--config", cfg}, 1, "registry owner configuration has an unknown JSON property"},
		{"kubernetes", []string{"kubernetes", "--config", cfg}, 1, "Kubernetes readback configuration has an unknown JSON property"},
		{"retired database declaration listener", []string{"database-reference", "--config", cfg}, 2, usage},
		{"retired route listener", []string{"route-reference", "--config", cfg}, 2, "usage: iori-adapter"},
		{"route reference controller", []string{"route-reference-controller", "--config", cfg}, 1, "route reference configuration has an unknown JSON property"},
		{"user", []string{"openbao-user", "--config", cfg}, 1, "Vault route configuration has an unknown JSON property"},
		{"workload", []string{"openbao-workload", "--config", cfg}, 1, "Vault workload route configuration has an unknown JSON property"},
		{"delivery", []string{"workload-delivery", "--config", cfg}, 1, "workload delivery owner configuration has an unknown JSON property"},
		{"multiple modes", []string{"registry", "--config", cfg, "openbao-workload"}, 2, "registry --config PATH"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), tc.args, &stdout, &stderr)
			result := stdout.String() + stderr.String()
			if code != tc.code || !strings.Contains(result, tc.want) {
				t.Fatalf("run returned %d and %q, want %d and %q", code, result, tc.code, tc.want)
			}
		})
	}
}

func TestManagedHTTPSIssuerClientAndReadinessModesRequireConfig(t *testing.T) {
	for _, mode := range []string{"managed-https-issuer", "managed-https-issuer-ready"} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), []string{mode, "--help"}, &stdout, &stderr); code != 0 ||
			!strings.Contains(stdout.String(), mode+" --config PATH") {
			t.Fatalf("%s does not expose its config argument: code=%d stdout=%q stderr=%q", mode, code, stdout.String(), stderr.String())
		}
	}
}
