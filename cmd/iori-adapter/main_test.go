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
		{"CNPG cut requires config", []string{"cnpg-audit-cut"}, 2, "cnpg-audit-cut --config PATH"},
		{"CNPG cut usage", []string{"cnpg-audit-cut", "--help"}, 0, "cnpg-audit-cut --config PATH"},
		{"CNPG cut rejects unknown input", []string{"cnpg-audit-cut", "--config", cfg}, 1, "CNPG native audit authority has an unknown JSON property"},
		{"OpenBao projection requires config", []string{"openbao-audit-projection"}, 2, "openbao-audit-projection --config PATH"},
		{"OpenBao projection usage", []string{"openbao-audit-projection", "--help"}, 0, "openbao-audit-projection --config PATH"},
		{"OpenBao projection rejects unknown input", []string{"openbao-audit-projection", "--config", cfg}, 1, "OpenBao native audit projection has an unknown JSON property"},
		{"gateway rejects alternate routes", []string{"public-gateway", "endpoint"}, 2, usage},
		{"gateway preparation requires Kubernetes origin", []string{"prepare-gateway"}, 2, usage},
		{"gateway enrollment rejects overrides", []string{"gateway-oauth", "--config", cfg}, 2, usage},
		{"vault enrollment wait requires origin", []string{"wait-openbao-vault-enrollment"}, 2, usage},
		{"vault enrollment wait rejects extra flags", []string{"wait-openbao-vault-enrollment", "https://192.0.2.10:6443", "extra"}, 2, usage},
		{"vault enrollment wait rejects DNS", []string{"wait-openbao-vault-enrollment", "https://wrong.test:443"}, 1, "invalid Kubernetes API origin for OpenBao bootstrap"},
		{"authorization requires origin", []string{"openbao-authorization-controller"}, 2, usage},
		{"authorization rejects extra flags", []string{"openbao-authorization-controller", "https://10.244.0.1:6443", "extra"}, 2, usage},
		{"authorization rejects DNS", []string{"openbao-authorization-controller", "https://wrong.test:443"}, 1, "invalid Kubernetes API origin for OpenBao bootstrap"},
		{"key consumer rejects explicit empty origin", []string{"wait-platform-key-consumer", "prt-iori", ""}, 1, "invalid Kubernetes API origin for OpenBao bootstrap"},
		{"key consumer rejects DNS", []string{"wait-platform-key-consumer", "prt-iori", "https://wrong.test:443"}, 1, "invalid Kubernetes API origin for OpenBao bootstrap"},
		{"D5 initializer requires origin", []string{"initialize-d5-lease-key", "installation", "release", "pin"}, 2, "PIN KUBERNETES_ORIGIN"},
		{"help", []string{"--help"}, 0, usage},
		{"observation query config", []string{"observation-query", "--config", cfg}, 2, usage},
		{"observation collector arguments", []string{"observation-collector", "extra"}, 2, usage},
		{"admission sync removed", []string{"kind-admission-cert", "sync"}, 2, usage},
		{"admission readiness removed", []string{"kind-admission-cert", "ready"}, 2, usage},
		{"controller flags", []string{"openbao-platform-controller", "--config", cfg}, 2, "usage: iori-adapter openbao-platform-controller"},
		{"certificate namespace", []string{"verify-bao-certificates", "other"}, 1, "unsupported OpenBao certificate namespace"},
		{"certificate profile needs a role hash", []string{"verify-bao-certificates", "prt-iori", "iori-base"}, 2, "NAMESPACE [iori-base ROLE_SHA256]"},
		{"certificate profile namespace", []string{"verify-bao-certificates", "prt-openbao", "iori-base", "wrong"}, 1, "unsupported OpenBao certificate profile"},
		{"certificate profile role hash", []string{"verify-bao-certificates", "prt-iori", "iori-base", "wrong"}, 1, "certificate roles mismatch"},
		{"key namespace", []string{"initialize-platform-keys", "other"}, 1, "invalid namespace for platform key initialization"},
		{"key consumer namespace", []string{"wait-platform-key-consumer", "other"}, 1, "invalid namespace for platform key initialization"},
		{"key consumer flags", []string{"wait-platform-key-consumer", "prt-iori", "--config", cfg}, 2, "usage: iori-adapter wait-platform-key-consumer NAMESPACE"},
		{"key flags", []string{"initialize-platform-keys", "prt-iori", "--config", cfg}, 2, "usage: iori-adapter initialize-platform-keys NAMESPACE"},
		{"proxy", []string{"proxy", "--config", cfg}, 1, "proxy configuration has an unknown JSON property"},
		{"registry", []string{"registry", "--config", cfg}, 1, "registry owner configuration has an unknown JSON property"},
		{"kubernetes", []string{"kubernetes", "--config", cfg}, 1, "Kubernetes readback configuration has an unknown JSON property"},
		{"route reference", []string{"route-reference", "--config", cfg}, 1, "route reference configuration has an unknown JSON property"},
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
