// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"strings"
	"testing"
)

func TestAssignmentControllerDecodesRoutedBootstrap(t *testing.T) {
	const input = `{"version":1,"environments":[{"routedBootstrap":{
		"componentId":"web","routeTargetId":"edge","routeId":"route","routeVersion":"v1",
		"slots":[{"targetId":"slot-a","clusterId":"cluster","namespaceUid":"namespace","deploymentUid":"deployment-a"},
		{"targetId":"slot-b","clusterId":"cluster","namespaceUid":"namespace","deploymentUid":"deployment-b"}],
		"bootstrapTargetId":"slot-a","sampler":{"origin":"https://slot-a.example","peerUri":"spiffe://iori.example/sampler"},
		"nativeSampler":{"evidenceTargetId":"runtime-a","connection":{"origin":"https://native-a.example","peerUri":"spiffe://iori.example/native-a"}}
	}}]}`
	var cfg assignmentControllerConfig
	if err := decodeStrictJSON([]byte(input), &cfg, "assignment controller configuration"); err != nil {
		t.Fatal(err)
	}
	routed := cfg.Environments[0].RoutedBootstrap
	if routed == nil || routed.ComponentID != "web" || routed.RouteTargetID != "edge" || routed.RouteID != "route" ||
		routed.RouteVersion != "v1" || len(routed.Slots) != 2 || routed.Slots[1].DeploymentUID != "deployment-b" ||
		routed.BootstrapTargetID != "slot-a" || routed.Sampler.Origin != "https://slot-a.example" ||
		routed.NativeSampler == nil || routed.NativeSampler.EvidenceTargetID != "runtime-a" ||
		routed.NativeSampler.Connection.Origin != "https://native-a.example" {
		t.Fatalf("routed configuration differs from the enrollment: %+v", routed)
	}
	wrongCase := strings.Replace(input, "deploymentUid", "deploymentUID", 1)
	if err := decodeStrictJSON([]byte(wrongCase), &cfg, "assignment controller configuration"); err == nil {
		t.Fatal("strict enrollment accepted a different physical identity wire property")
	}
}
