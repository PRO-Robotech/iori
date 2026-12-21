// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"strings"
	"testing"
)

func TestAssignmentControllerDecodesCNPGMigrationProofModel(t *testing.T) {
	const label = "assignment controller configuration"
	const prefix = `{"databaseOrderDirectory":{"migrationProof":{"model":`
	const suffix = `}}}`
	digest := "sha256:" + strings.Repeat("a", 64)
	model := `{"Revision":"1","Digest":"` + digest + `"}`
	var cfg assignmentControllerConfig
	if err := decodeStrictJSON([]byte(prefix+model+suffix), &cfg, label); err != nil {
		t.Fatal(err)
	}
	if cfg.DatabaseOrderDirectory == nil || cfg.DatabaseOrderDirectory.MigrationProof == nil {
		t.Fatal("decoded configuration is missing its migration proof")
	}
	if pin := cfg.DatabaseOrderDirectory.MigrationProof.Model; pin.Revision != "1" || pin.Digest != digest {
		t.Fatalf("decoded migration model pin = %+v", pin)
	}

	for _, tc := range []struct{ name, model, want string }{
		{"revision case variant", strings.Replace(model, `"Revision"`, `"revision"`, 1), " has an unknown JSON property"},
		{"digest case variant", strings.Replace(model, `"Digest"`, `"digest"`, 1), " has an unknown JSON property"},
		{"additional field", strings.Replace(model, "{", `{"Other":"value",`, 1), " has an unknown JSON property"},
		{"duplicate revision", strings.Replace(model, "{", `{"Revision":"2",`, 1), " has a duplicate JSON property"},
		{"numeric revision", strings.Replace(model, `"1"`, `1`, 1), ".Revision has an invalid JSON type or range"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg assignmentControllerConfig
			err := decodeStrictJSON([]byte(prefix+tc.model+suffix), &cfg, label)
			want := label + ".databaseOrderDirectory.migrationProof.model" + tc.want
			if err == nil || err.Error() != want {
				t.Fatalf("decode error = %v, want %q", err, want)
			}
		})
	}
}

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
