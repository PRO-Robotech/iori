// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
)

func TestSnapshotWindowRejectsAnUnobservedPoint(t *testing.T) {
	sampler := new(SnapshotSampler)
	now := time.Now().UTC().Truncate(time.Millisecond)
	window := SnapshotWindow{owner: sampler, notBefore: now.Add(-2 * time.Second), expiresAt: now.Add(time.Second)}
	for _, at := range []time.Time{
		window.NotBefore().Add(-time.Millisecond),
		now.Add(time.Minute),
		now.Add(time.Microsecond),
	} {
		if _, err := sampler.Finish(t.Context(), window, at); !errors.Is(err, ErrLaunchUnavailable) {
			t.Fatalf("invalid point %s: %v", at, err)
		}
	}
}

func TestSameWorkloadRequiresTheSameRuntimeAndPodVersions(t *testing.T) {
	makeRead := func() snapshotRead {
		return snapshotRead{clusterID: "cluster", namespaceUID: "namespace", resourceVersion: "101",
			selection: effectreadback.WorkloadSelection{InstanceIDs: []string{"one", "two"}},
			instances: []effectreadback.NativeWorkloadInstance{
				{Instance: statusevidence.Instance{InstanceID: "one", ProfileID: "profile"}, PodResourceVersion: "93", RuntimeStateVersion: "task-a"},
				{Instance: statusevidence.Instance{InstanceID: "two", ProfileID: "profile"}, PodResourceVersion: "97", RuntimeStateVersion: "task-b"},
			}}
	}
	first, last := makeRead(), makeRead()
	last.resourceVersion = "114" // Unrelated cluster activity can advance the LIST revision.
	if !first.sameWorkload(last) {
		t.Fatal("the same observed objects should match")
	}
	for _, change := range []func(*snapshotRead){
		func(read *snapshotRead) { read.instances[0].PodResourceVersion = "104" },
		func(read *snapshotRead) { read.instances[1].RuntimeStateVersion = "different-task" },
		func(read *snapshotRead) { read.instances[1].ProfileID = "other-profile" },
		func(read *snapshotRead) { read.selection.InstanceIDs = []string{"two"} },
	} {
		last := makeRead()
		change(&last)
		if first.sameWorkload(last) {
			t.Fatal("changed source could cover an earlier observation point")
		}
	}
}
