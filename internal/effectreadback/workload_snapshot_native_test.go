// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestNewNativeWorkloadSnapshot(t *testing.T) {
	input := nativeWorkloadSnapshotFixture()
	snapshot, err := NewNativeWorkloadSnapshot(input)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.SnapshotID != input.SnapshotID || snapshot.Scope != input.Scope || snapshot.TargetID != input.TargetID ||
		snapshot.InstallationID != input.InstallationID || snapshot.ComponentID != input.ComponentID ||
		snapshot.MeasuredAt != input.MeasuredAt.UTC() || snapshot.ValidFrom != input.ValidFrom.UTC() ||
		snapshot.ValidThrough != input.ValidThrough.UTC() || !slices.Equal(snapshot.InstanceIDs, []string{"pod-a", "pod-z"}) {
		t.Fatalf("snapshot metadata = %+v", snapshot)
	}
	item := statusevidence.ReadItem{Kind: statusevidence.KindInstances, ComponentID: snapshot.ComponentID, InstanceIDs: snapshot.InstanceIDs}
	data, instances, err := validateInstances(snapshot.Data, item)
	if err != nil {
		t.Fatal(err)
	}
	if data.ClusterID != input.ClusterID || data.NamespaceUID != input.NamespaceUID || data.ResourceVersion != input.ResourceVersion || data.SlotEpoch != nil {
		t.Fatalf("payload metadata = %+v", data)
	}
	for i, source := range []NativeWorkloadInstance{input.Instances[1], input.Instances[0]} {
		wire := data.Instances[i]
		if wire.PodResourceVersion != source.PodResourceVersion || wire.NodeUID != source.NodeUID ||
			wire.ContainerID != source.ContainerID || wire.RuntimeStateVersion != source.RuntimeStateVersion ||
			wire.Platform.OS != "linux" || wire.Platform.Architecture != "amd64" || wire.Platform.Variant == nil || *wire.Platform.Variant != "" {
			t.Fatalf("wire instance %d = %+v", i, wire)
		}
		want := source.Instance
		want.Bindings = append([]statusevidence.Binding{}, want.Bindings...)
		slices.SortFunc(want.Bindings, func(a, b statusevidence.Binding) int { return strings.Compare(a.Slot, b.Slot) })
		if !reflect.DeepEqual(instances[i], want) || wire.Bindings == nil || wire.ProfileID == nil || *wire.ProfileID != want.ProfileID {
			t.Fatalf("instance %d = %+v, want %+v", i, instances[i], want)
		}
	}
	if input.InstanceIDs[0] != "pod-z" || input.Instances[0].InstanceID != "pod-z" || input.Instances[0].Bindings[0].Slot != "LOG_LEVEL" {
		t.Fatal("constructor reordered the input")
	}
	slices.Reverse(input.InstanceIDs)
	slices.Reverse(input.Instances[0].Bindings)
	slices.Reverse(input.Instances)
	repeat, err := NewNativeWorkloadSnapshot(input)
	if err != nil || repeat.SnapshotID != snapshot.SnapshotID || !bytes.Equal(repeat.Data, snapshot.Data) {
		t.Fatalf("repeat differed: error = %v, payload = %s", err, repeat.Data)
	}
	input.InstanceIDs[0] = "pod-other"
	if !slices.Equal(snapshot.InstanceIDs, []string{"pod-a", "pod-z"}) {
		t.Fatalf("snapshot aliases caller selection = %v", snapshot.InstanceIDs)
	}
}

func TestNewNativeWorkloadSnapshotRejectsIncompleteOrMismatchedFacts(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*NativeWorkloadSnapshotInput)
	}{
		{"missing stable ID", func(in *NativeWorkloadSnapshotInput) { in.SnapshotID = "" }},
		{"invalid interval", func(in *NativeWorkloadSnapshotInput) { in.ValidThrough = in.MeasuredAt.Add(time.Second) }},
		{"missing collection version", func(in *NativeWorkloadSnapshotInput) { in.ResourceVersion = "" }},
		{"invalid text in collection version", func(in *NativeWorkloadSnapshotInput) { in.ResourceVersion = "\xff" }},
		{"missing selected Pod", func(in *NativeWorkloadSnapshotInput) { in.Instances = in.Instances[:1] }},
		{"unselected Pod", func(in *NativeWorkloadSnapshotInput) { in.InstanceIDs[0] = "pod-other" }},
		{"duplicate Pod", func(in *NativeWorkloadSnapshotInput) { in.Instances[1] = in.Instances[0] }},
		{"not Ready", func(in *NativeWorkloadSnapshotInput) { in.Instances[0].Ready = false }},
		{"unverified identical image", func(in *NativeWorkloadSnapshotInput) {
			in.Instances[0].RuntimeImageDigest = in.Instances[0].ImageDigest
			in.Instances[0].RuntimeImageVerified = false
		}},
		{"wrong generation", func(in *NativeWorkloadSnapshotInput) { in.Instances[0].Generation-- }},
		{"wrong revision", func(in *NativeWorkloadSnapshotInput) { in.Instances[0].Revision-- }},
		{"wrong backend cluster", func(in *NativeWorkloadSnapshotInput) { in.Instances[0].Backend.ClusterID = "cluster-other" }},
		{"wrong backend namespace", func(in *NativeWorkloadSnapshotInput) { in.Instances[0].Backend.NamespaceUID = "ns-other" }},
		{"wrong backend Pod", func(in *NativeWorkloadSnapshotInput) { in.Instances[0].Backend.PodUID = "pod-other" }},
		{"missing profile on Pod without bindings", func(in *NativeWorkloadSnapshotInput) { in.Instances[1].ProfileID = "" }},
		{"missing Pod version", func(in *NativeWorkloadSnapshotInput) { in.Instances[0].PodResourceVersion = "" }},
		{"missing node UID", func(in *NativeWorkloadSnapshotInput) { in.Instances[0].NodeUID = "" }},
		{"missing container identity", func(in *NativeWorkloadSnapshotInput) { in.Instances[0].ContainerID = "" }},
		{"missing runtime version", func(in *NativeWorkloadSnapshotInput) { in.Instances[0].RuntimeStateVersion = "" }},
		{"physical Vault reference", func(in *NativeWorkloadSnapshotInput) { in.Instances[0].Bindings[0].ID = "secret/data/private" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := nativeWorkloadSnapshotFixture()
			test.mutate(&input)
			snapshot, err := NewNativeWorkloadSnapshot(input)
			if !errors.Is(err, ErrInvalidWorkloadSnapshot) || len(snapshot.Data) != 0 || snapshot.SnapshotID != "" {
				t.Fatalf("snapshot = %+v, error = %v", snapshot, err)
			}
		})
	}
}

func nativeWorkloadSnapshotFixture() NativeWorkloadSnapshotInput {
	measured := time.Date(2026, 12, 6, 12, 0, 0, 0, time.FixedZone("UTC+03", 3*60*60))
	input := NativeWorkloadSnapshotInput{
		WorkloadSelection: WorkloadSelection{
			InstallationID: "installation", TargetID: "cluster~one", ComponentID: "web", InstanceIDs: []string{"pod-z", "pod-a"},
			Scope: statusevidence.Scope{
				Address: store.Address{AccountID: "test-account", ProjectID: "test-project",
					ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"},
				AssignmentGeneration: 3, SpecRevision: 4, ProtectedTargetsDigest: payloadTestPlan,
			},
		},
		SnapshotID: "native-123", MeasuredAt: measured, ValidFrom: measured.Add(-2 * time.Second), ValidThrough: measured.Add(-time.Second),
		ClusterID: "cluster-one", NamespaceUID: "ns-one", ResourceVersion: "list-version",
	}
	for _, id := range input.InstanceIDs {
		input.Instances = append(input.Instances, NativeWorkloadInstance{
			Instance: statusevidence.Instance{
				InstanceID: id, WorkloadUID: "deployment-1", Generation: 3, Revision: 4, Ready: true, RuntimeImageVerified: true,
				ImageDigest: payloadTestImage, RuntimeImageDigest: payloadTestRuntime, AppliedFingerprint: payloadTestApply,
				LaunchPlanDigest: payloadTestPlan, ProfileID: "profile-1",
				Backend: statusevidence.Backend{ClusterID: input.ClusterID, NamespaceUID: input.NamespaceUID, PodUID: id},
			},
			PodResourceVersion: "pod-version-" + id, NodeUID: "node-" + id, ContainerID: "containerd://" + id, RuntimeStateVersion: "runtime-version-" + id,
		})
	}
	input.Instances[0].Bindings = []statusevidence.Binding{
		{Kind: "config", ID: "icf-0123456789abcdefg", Version: "7", Slot: "LOG_LEVEL"},
		{Kind: "secret", ID: "ise-0123456789abcdefg", Version: "9", Slot: "API_KEY"},
	}
	return input
}
