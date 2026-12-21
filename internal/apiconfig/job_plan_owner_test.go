// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"strings"
	"testing"
)

func TestWorkloadPlanOwnerRejectsStandaloneJobObservation(t *testing.T) {
	const label = "workload plan owner configuration"
	for _, raw := range []string{
		`{"version":1,"protectedJob":{}}`,
		`{"version":1,"protectedJob":{"slot":{"namespaceUid":"00000000-0000-4000-8000-000000000001"},"material":{"kubernetes":{"readTokenFile":"/private/reader"}}}}`,
	} {
		var cfg workloadPlanOwnerConfiguration
		if err := decodeStrictJSON([]byte(raw), &cfg, label); err == nil || !strings.Contains(err.Error(), "unknown JSON property") {
			t.Fatalf("standalone Job observation must not receive Kubernetes credentials: %v", err)
		}
	}
}

func TestDecodeControllerObservedJobMaterial(t *testing.T) {
	const label = "installed Job plan"
	const raw = `{"material":{"clusterId":"cluster-a","kanameOrigin":"https://kaname.example","protectedOwnerOrigin":"https://delivery.example"}}`
	var cfg proxyNativeJobPlanConfig
	if err := decodeStrictJSON([]byte(raw), &cfg, label); err != nil {
		t.Fatal(err)
	}
	if cfg.Material != (proxyJobMaterial{ClusterID: "cluster-a", KanameOrigin: "https://kaname.example", ProtectedOwnerOrigin: "https://delivery.example"}) {
		t.Fatal("incomplete published Job material reference")
	}
	for _, tc := range []struct{ name, replace, reason string }{
		{"Kubernetes reader", `"kubernetes":{"readTokenFile":"/private/reader"},"clusterId"`, "has an unknown JSON property"},
		{"unknown material property", `"unknown":true,"clusterId"`, "has an unknown JSON property"},
		{"case variant", `"ClusterId"`, "has an unknown JSON property"},
		{"duplicate", `"clusterId":"cluster-b","clusterId"`, "has a duplicate JSON property"},
		{"escaped duplicate", `"cluster\u0049d":"cluster-b","clusterId"`, "has a duplicate JSON property"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.Replace(raw, `"clusterId"`, tc.replace, 1)
			var cfg proxyNativeJobPlanConfig
			err := decodeStrictJSON([]byte(input), &cfg, label)
			want := label + ".material " + tc.reason
			if err == nil || err.Error() != want {
				t.Fatalf("decode error = %v, want %q", err, want)
			}
		})
	}
}
