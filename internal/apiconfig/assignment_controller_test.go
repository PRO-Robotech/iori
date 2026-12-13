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
		"nativeSampler":{"evidenceTargetId":"runtime-a","connection":{"origin":"https://native-a.example","peerUri":"spiffe://iori.example/native-a"}},
		"successor":{"targetId":"slot-b","sampler":{"origin":"https://slot-b.example","peerUri":"spiffe://iori.example/sampler-b"},
		"nativeSampler":{"origin":"https://native-b.example","peerUri":"spiffe://iori.example/native-b"}},
		"status":{"endpoint":"https://app.example/ready","capture":{"origin":"https://capture.example","peerUri":"spiffe://iori.example/capture"},
		"readback":{"origin":"https://readback.example","peerUri":"spiffe://iori.example/readback"},
		"successorReadback":{"origin":"https://readback-b.example","peerUri":"spiffe://iori.example/readback-b"}}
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
		routed.NativeSampler.Connection.Origin != "https://native-a.example" ||
		routed.Successor == nil || routed.Successor.TargetID != "slot-b" ||
		routed.Successor.Sampler.PeerURI != "spiffe://iori.example/sampler-b" ||
		routed.Successor.NativeSampler.Origin != "https://native-b.example" ||
		routed.Status == nil || routed.Status.Endpoint != "https://app.example/ready" ||
		routed.Status.Capture.Origin != "https://capture.example" || routed.Status.Readback.Origin != "https://readback.example" ||
		routed.Status.SuccessorReadback == nil || routed.Status.SuccessorReadback.PeerURI != "spiffe://iori.example/readback-b" {
		t.Fatalf("routed configuration differs from the enrollment: %+v", routed)
	}
	wrongCase := strings.Replace(input, "deploymentUid", "deploymentUID", 1)
	if err := decodeStrictJSON([]byte(wrongCase), &cfg, "assignment controller configuration"); err == nil {
		t.Fatal("strict enrollment accepted a different physical identity wire property")
	}
	wrongCase = strings.Replace(input, `"successor":{"targetId"`, `"successor":{"targetID"`, 1)
	if err := decodeStrictJSON([]byte(wrongCase), &cfg, "assignment controller configuration"); err == nil {
		t.Fatal("strict enrollment accepted a different successor slot wire property")
	}
	wrongCase = strings.Replace(input, "successorReadback", "successorReadBack", 1)
	if err := decodeStrictJSON([]byte(wrongCase), &cfg, "assignment controller configuration"); err == nil {
		t.Fatal("strict enrollment accepted a different successor readback wire property")
	}
}
