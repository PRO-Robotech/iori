// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"reflect"
	"strings"
	"testing"
)

func TestDecodeProtectedJobPlanSlot(t *testing.T) {
	const label = "workload plan owner configuration"
	const raw = `{
		"version":1,
		"protectedJob":{"slot":{
			"accountId":"account-a",
			"projectId":"project-a",
			"applicationId":"iap-0123456789abcdefg",
			"environmentId":"ien-0123456789abcdefg",
			"clusterId":"cluster-a",
			"namespaceUid":"00000000-0000-4000-8000-000000000001",
			"selectorLabels":{"component":"migration"},
			"componentId":"migration",
			"serviceAccountUid":"00000000-0000-4000-8000-000000000002"
		}}
	}`
	var cfg workloadPlanOwnerConfiguration
	if err := decodeStrictJSON([]byte(raw), &cfg, label); err != nil {
		t.Fatal(err)
	}
	want := protectedJobPlanSlot{
		AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-0123456789abcdefg",
		EnvironmentID: "ien-0123456789abcdefg", ClusterID: "cluster-a",
		NamespaceUID: "00000000-0000-4000-8000-000000000001", SelectorLabels: map[string]string{"component": "migration"},
		ComponentID: "migration", ServiceAccountUID: "00000000-0000-4000-8000-000000000002",
	}
	if cfg.ProtectedJob == nil || !reflect.DeepEqual(cfg.ProtectedJob.Slot, want) {
		t.Fatalf("protected Job slot did not retain every field: %+v", cfg.ProtectedJob)
	}

	for _, tc := range []struct{ name, replace, reason string }{
		{"unknown slot property", `"unknown":true,"accountId"`, "has an unknown JSON property"},
		{"case variant of slot property", `"AccountId"`, "has an unknown JSON property"},
		{"duplicate slot property", `"accountId":"account-b","accountId"`, "has a duplicate JSON property"},
		{"duplicate escaped slot property", `"account\u0049d":"account-b","accountId"`, "has a duplicate JSON property"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.Replace(raw, `"accountId"`, tc.replace, 1)
			var cfg workloadPlanOwnerConfiguration
			err := decodeStrictJSON([]byte(input), &cfg, label)
			want := label + ".protectedJob.slot " + tc.reason
			if err == nil || err.Error() != want {
				t.Fatalf("decode error = %v, want %q", err, want)
			}
		})
	}
}
