// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"net/netip"
	"strings"
	"testing"
)

func TestDecodeKindWALOwnerCNPGAddresses(t *testing.T) {
	const raw = `{
		"version": 1,
		"installationId": "iori-mvp",
		"profile": "kind-single-node",
		"timeout": "3s",
		"postgres": {
			"maxReplyAge": "3s",
			"cnpg": {
				"namespace": "prt-iori",
				"clusterName": "iori-postgres",
				"clusterUid": "10000000-0000-4000-8000-000000000001",
				"primary": {
					"peerIdentity": "cnpg-10000000-0000-4000-8000-000000000002",
					"podName": "iori-postgres-1",
					"podUid": "10000000-0000-4000-8000-000000000002",
					"podIp": "10.244.0.22"
				},
				"standby": {
					"peerIdentity": "cnpg-10000000-0000-4000-8000-000000000003",
					"podName": "iori-postgres-2",
					"podUid": "10000000-0000-4000-8000-000000000003",
					"podIp": "10.244.0.24"
				}
			}
		}
	}`
	const label = "WAL owner configuration"
	var config walOwnerConfiguration
	if err := decodeStrictJSON([]byte(raw), &config, label); err != nil {
		t.Fatal(err)
	}
	topology := config.Postgres.CNPG
	if topology == nil || !topology.Valid() || topology.Primary.PodIP != netip.MustParseAddr("10.244.0.22") ||
		topology.Standby.PodIP != netip.MustParseAddr("10.244.0.24") {
		t.Fatal("expected both installed CNPG Pod IP addresses")
	}
	for _, tc := range []struct {
		name        string
		replacement string
		wantError   string
	}{
		{"null", `null`, "valid IP address string"},
		{"object", `{}`, "valid IP address string"},
		{"empty", `""`, "valid IP address string"},
		{"invalid address", `"10.244.0.256"`, "valid IP address string"},
		{"with port", `"10.244.0.22:5432"`, "valid IP address string"},
		{"unknown property", `"10.244.0.22", "address": "10.244.0.22"`, "unknown JSON property"},
		{"duplicate property", `"10.244.0.22", "podIp": "10.244.0.23"`, "duplicate JSON property"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var config walOwnerConfiguration
			input := strings.Replace(raw, `"10.244.0.22"`, tc.replacement, 1)
			err := decodeStrictJSON([]byte(input), &config, label)
			if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("expected %q, got %v", tc.wantError, err)
			}
		})
	}
}
