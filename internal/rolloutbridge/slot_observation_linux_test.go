// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const slotSourceReceipt = "native-runtime-receipt"

func TestSlotControllerPublishesOnlyAnExactStableWindow(t *testing.T) {
	binding, request := nativeSampleFixture()
	request.Replicas = 1
	_, edit := testEdit()
	edit.Fence, edit.Epoch, edit.Change.PreviousEpoch = request.Fence, 2, 1
	deployment := workloadfence.Object{ClusterID: edit.Slot.ClusterID, Namespace: binding.Route.Address.AccountID,
		NamespaceUID: edit.Slot.NamespaceUID, Name: "workload", UID: edit.Slot.DeploymentUID}
	config := rolloutsampler.Config{Route: binding.Route, Deployment: deployment, ComponentID: binding.ComponentID,
		Workload: workloadfence.Key{InstallationID: binding.Route.InstallationID, Address: binding.Route.Address,
			OwnerID: "workload-owner", TargetID: binding.SlotTargetID},
		EvidenceTargetID: binding.EvidenceTargetID, ServiceAccountUID: "service-account", Timeout: time.Second}
	marker, err := workloadfence.RoutedCommandMarker(config.Workload, deployment, binding.ComponentID,
		workloadfence.RouteReservation{Scope: binding.Route, Edit: edit})
	if err != nil {
		t.Fatal(err)
	}

	material := testCredentials(t)
	for _, failure := range []string{"", "source receipt", "pod UID", "command marker", "edit advance"} {
		name := failure
		if name == "" {
			name = "stable"
		}
		t.Run(name, func(t *testing.T) {
			dependencies := &slotObservationDependencies{edit: edit, marker: marker, failure: failure}
			sampler, err := rolloutsampler.New(config, dependencies, dependencies, dependencies, dependencies, dependencies)
			if err != nil {
				t.Fatal(err)
			}
			api := startSlotObservationAPI(t, binding, sampler)
			server := material.serve(t, material.observer, api, 0)
			client, err := NewSampleClient(material.config(server, observerPeer, material.controller))
			if err != nil {
				t.Fatal(err)
			}
			window, err := client.BeginSample(t.Context(), binding.Route, binding.SlotTargetID, request)
			if err != nil {
				t.Fatal(err)
			}
			at := window.NotBefore
			if !waitForObservationPoint(t.Context(), at) {
				t.Fatal("could not reach observation point")
			}
			source := slotSourceReceipt
			if failure == "source receipt" {
				source = "foreign-receipt"
			}
			result, err := client.FinishSampleFrom(t.Context(), binding.Route, binding.SlotTargetID, request, window, at, source)
			published := dependencies.published.Load()
			if failure == "" {
				if err != nil || published == nil || result.SnapshotID == slotSourceReceipt || result.SnapshotID != published.SnapshotID ||
					!result.Selection.ObservedAt.Equal(at) || !published.ValidFrom.Equal(at) || !published.ValidThrough.Equal(at) ||
					!slices.Equal(result.Selection.InstanceIDs, []string{"pod"}) {
					t.Fatalf("finish = %+v, %v, published %+v", result, err, published)
				}
			} else if err != routeledger.ErrUnavailable || published != nil {
				t.Fatalf("unproven observation reached publication: %+v, %v, published %+v", result, err, published)
			}
			before := dependencies.reads.Load()
			if _, err := client.FinishSampleFrom(t.Context(), binding.Route, binding.SlotTargetID, request, window, at, slotSourceReceipt); err != routeledger.ErrUnavailable ||
				dependencies.reads.Load() != before {
				t.Fatalf("replay reached Kubernetes: %v", err)
			}
		})
	}
}

type slotObservationDependencies struct {
	edit          routeledger.SlotEdit
	marker        string
	failure       string
	reads         atomic.Int32
	authorityRead atomic.Int32
	published     atomic.Pointer[effectreadback.WorkloadSnapshot]
}

func (d *slotObservationDependencies) ReadAppliedSlot(context.Context, routeledger.Scope, routeledger.Fence, string) (routeledger.SlotEdit, error) {
	edit := d.edit
	if d.authorityRead.Add(1) == 2 && d.failure == "edit advance" {
		edit.Epoch++
		edit.Change.PreviousEpoch++
	}
	return edit, nil
}

func (d *slotObservationDependencies) ReadWorkloadPlan(_ context.Context, q effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error) {
	slot := d.edit.Slot
	return &effectreadback.WorkloadPlan{Target: store.FenceTarget{Kind: "workloads", TargetID: slot.TargetID},
		Scope: q.Scope, ComponentID: q.ComponentID, ClusterID: slot.ClusterID, NamespaceUID: slot.NamespaceUID,
		ServiceAccountUID: "service-account", ProfileID: "profile", ProfileDigest: testDigest("a"), LaunchPlanDigest: testDigest("a")}, nil
}

func (d *slotObservationDependencies) Observe(_ context.Context, query kubeobserve.RoutedDeploymentQuery) (kubeobserve.RoutedDeploymentObservation, error) {
	podUID, marker := kubeobserve.UID("pod"), d.marker
	if d.reads.Add(1) == 2 {
		switch d.failure {
		case "command marker":
			marker = "cmd-" + testDigest("b")[len("sha256:"):]
		case "pod UID":
			podUID = "new-pod"
		}
	}
	if query.CommandMarker != marker || query.Replicas != 1 {
		return kubeobserve.RoutedDeploymentObservation{}, kubeobserve.ErrPodProvenanceMismatch
	}
	slot := d.edit.Slot
	return kubeobserve.RoutedDeploymentObservation{ClusterID: slot.ClusterID, DeploymentUID: kubeobserve.UID(slot.DeploymentUID),
		NamespaceUID: kubeobserve.UID(slot.NamespaceUID), OpeningPodListVersion: "open", ClosingPodListVersion: "close",
		Cohort: []kubeobserve.RoutedDeploymentPodVersion{{Name: "pod", UID: podUID, ResourceVersion: "rv", Ready: true}},
		Pods: []kubeobserve.RoutedDeploymentPod{{Pod: kubeobserve.Pod{Name: "pod", UID: podUID, ResourceVersion: "rv"},
			Container: kubeobserve.ContainerStatus{Name: "app", ContainerID: "containerd://instance"}}}, ObservedAt: time.Now(),
	}, nil
}

func (d *slotObservationDependencies) ReadWorkloadSnapshot(_ context.Context, query effectreadback.WorkloadSnapshotQuery) (*effectreadback.WorkloadSnapshot, error) {
	slot := d.edit.Slot
	digest := testDigest("a")
	instance := effectreadback.NativeWorkloadInstance{
		Instance: statusevidence.Instance{InstanceID: "pod", WorkloadUID: slot.DeploymentUID, Ready: true, RuntimeImageVerified: true,
			ProfileID: "profile", ImageDigest: digest, RuntimeImageDigest: digest, AppliedFingerprint: digest, LaunchPlanDigest: digest,
			Generation: query.Scope.AssignmentGeneration, Revision: query.Scope.SpecRevision,
			Backend: statusevidence.Backend{ClusterID: slot.ClusterID, NamespaceUID: slot.NamespaceUID, PodUID: "pod"}},
		PodResourceVersion: "rv", NodeUID: "node", ContainerID: "containerd://instance", RuntimeStateVersion: "state-rv",
	}
	reply, err := effectreadback.NewNativeWorkloadSnapshot(effectreadback.NativeWorkloadSnapshotInput{
		WorkloadSelection: query.WorkloadSelection, SnapshotID: slotSourceReceipt, ClusterID: slot.ClusterID, NamespaceUID: slot.NamespaceUID,
		ResourceVersion: "list-rv", Instances: []effectreadback.NativeWorkloadInstance{instance}, MeasuredAt: time.Now(),
		ValidFrom: query.ObservedAt.Add(-time.Millisecond), ValidThrough: query.ObservedAt,
	})
	return &reply, err
}

func (d *slotObservationDependencies) PublishWorkloadSnapshot(_ context.Context, snapshot effectreadback.WorkloadSnapshot) error {
	d.published.Store(&snapshot)
	return nil
}
