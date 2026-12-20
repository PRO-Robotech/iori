// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package spec

import (
	"bytes"
	"fmt"
	"maps"
	"testing"

	"google.golang.org/protobuf/proto"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestSuspensionPreservesReplicaCountAndSavedDigests(t *testing.T) {
	for _, rules := range []int64{Version3, Version4} {
		t.Run(fmt.Sprint(rules), func(t *testing.T) {
			worker := testWorker()
			worker.Replicas = proto.Int32(3)
			declaration := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{worker}}
			if rules == Version4 {
				declaration.SchemaVersion = "2"
				declaration.DatabaseRequests = []*ioriv1.DatabaseRequest{{Id: "data", Class: DatabaseClassPostgresSmall}}
			}
			original, err := NormalizeV1(declaration, rules)
			if err != nil || bytes.Contains(original.JSON, []byte("suspended")) {
				t.Fatalf("existing canonical declaration changed: %s, %v", original.JSON, err)
			}
			worker.Suspended = true
			stopped, err := NormalizeV1(declaration, rules)
			if err != nil || stopped.Spec.Components[0].GetReplicas() != 3 || stopped.Digest == original.Digest ||
				stopped.ComponentFingerprints["worker"] == original.ComponentFingerprints["worker"] {
				t.Fatalf("suspension did not preserve desired scale and produce a new fingerprint: %+v, %v", stopped, err)
			}
			stopped.Spec.Components[0].Suspended = false
			started, err := NormalizeV1(stopped.Spec, rules)
			if err != nil || !bytes.Equal(started.JSON, original.JSON) || started.Digest != original.Digest ||
				!maps.Equal(started.ComponentFingerprints, original.ComponentFingerprints) {
				t.Fatalf("restored declaration changed its original encoding: %s, %v", started.JSON, err)
			}
		})
	}
}

func TestSuspensionRejectsIncompatibleOrdinaryWorkloads(t *testing.T) {
	for _, tc := range []struct {
		name       string
		components []*ioriv1.ComponentSpec
		rules      int64
	}{
		{"old rules", []*ioriv1.ComponentSpec{testWeb("web", nil)}, Version2},
		{"job", []*ioriv1.ComponentSpec{testJob()}, Version3},
		{"explicit route", []*ioriv1.ComponentSpec{testWeb("web", &ioriv1.ExternalRef{Id: "route", Version: "v2"})}, Version3},
		{"multiple components", []*ioriv1.ComponentSpec{testWorker(), testWeb("web", nil)}, Version3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.components[0].Suspended = true
			_, err := NormalizeV1(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: tc.components}, tc.rules)
			assertSpecViolation(t, err, "/components/0/suspended", "FORMAT")
		})
	}
}
