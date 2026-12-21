// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

func TestCNPGInstallationSettingsClosedSchema(t *testing.T) {
	const prefix = "ghcr.io/cloudnative-pg/"
	profile := cnpgInstallationSettings{
		OperatorImage: prefix + "cloudnative-pg:1.31.0@sha256:" + strings.Repeat("1", 64),
		PostgresImage: prefix + "postgresql:18.6-system-trixie@sha256:" + strings.Repeat("2", 64),
		StorageClass:  "standard", StorageGiB: 2, CPURequestMilli: 100, CPULimitMilli: 1000, MemoryRequestMiB: 128, MemoryLimitMiB: 512,
	}
	raw, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	valid := func(b string) bool {
		var got cnpgInstallationSettings
		return decodeStrictJSON([]byte(b), &got, "installation profile") == nil && dbordereffect.ValidCNPGInstallationPlanSettings(got.plan())
	}
	if !valid(string(raw)) {
		t.Fatal("canonical settings rejected")
	}
	for _, bad := range []string{
		`"Namespace":{}`, `"Writer":{}`, `"AccountCA":{}`, `"MigrationBootstrap":true`, `"ExporterTLS":true`,
		`"RestrictRuntimeHBA":false`, `"AdmissionProfileDigest":""`, `"StorageGiB":2`, `"storageGiB":2`, `"-":false`,
	} {
		if valid("{" + bad + "," + string(raw[1:])) {
			t.Fatalf("accepted field %s", bad)
		}
	}
	for _, n := range []string{"-1", "0", "4294967296", "2e0", "2.0", "null", `"2"`} {
		if valid(strings.Replace(string(raw), `"StorageGiB":2`, `"StorageGiB":`+n, 1)) {
			t.Fatalf("accepted size %q", n)
		}
	}
	for _, bad := range []string{`"MemoryLimitMiB":64`, `"CPULimitMilli":10`, `"PostgresImage":"latest"`} {
		var changed map[string]json.RawMessage
		if err := json.Unmarshal(raw, &changed); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte("{"+bad+"}"), &changed); err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(changed)
		if err != nil || valid(string(data)) {
			t.Fatalf("accepted setting %s", bad)
		}
	}
}
