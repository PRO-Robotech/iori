// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutsampler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func TestSamplerPublishesOnlyAStablePhysicalAndRuntimeJoin(t *testing.T) {
	for _, test := range []struct {
		name        string
		mutate      func(*sampleFixture)
		replicas    int32
		wantPublish bool
	}{
		{name: "independent authority pending once", wantPublish: true},
		{name: "one Ready instance in a stable cohort of three", replicas: 3, wantPublish: true},
		{name: "different collection versions with identical objects", wantPublish: true, mutate: func(f *sampleFixture) {
			f.mutateObservation = func(read int, result *kubeobserve.RoutedDeploymentObservation) {
				if read == 2 {
					result.OpeningPodListVersion = "list-open-next"
					result.ClosingPodListVersion = "list-close-next"
				}
			}
		}},
		{name: "a nonready Pod changed during observation", replicas: 3, mutate: func(f *sampleFixture) { f.unstableNonReadyPod = true }},
		{name: "same UID restarted before publication", mutate: func(f *sampleFixture) { f.unstablePod = true }},
		{name: "new applied epoch", mutate: func(f *sampleFixture) { f.unstableEpoch = true }},
		{name: "runtime belongs to another container", mutate: func(f *sampleFixture) { f.wrongContainer = true }},
		{name: "runtime does not cover chosen point", mutate: func(f *sampleFixture) { f.oldSnapshot = true }},
		{name: "runtime already contains asserted epoch", mutate: func(f *sampleFixture) { f.assertedEpoch = true }},
		{name: "runtime reported a different Vault key version", mutate: func(f *sampleFixture) { f.wrongBinding = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, config, request := newSampleFixture(t)
			if test.replicas != 0 {
				fixture.replicas, request.Replicas = test.replicas, test.replicas
			}
			if test.mutate != nil {
				test.mutate(fixture)
			}
			sampler, err := New(config, fixture, fixture, fixture, fixture, fixture)
			if err != nil {
				t.Fatal(err)
			}
			got, err := sampler.Sample(t.Context(), request)
			if !test.wantPublish {
				if !errors.Is(err, ErrUnavailable) || fixture.published != nil {
					t.Fatalf("unproven snapshot reached publisher: result=%+v, err=%v", got, err)
				}
				return
			}
			if err != nil || fixture.published == nil || fixture.runtimeCalls != 2 || fixture.slotCalls != 2 || fixture.podCalls != 2 {
				t.Fatalf("sample=%+v, err=%v, calls runtime=%d slot=%d pod=%d", got, err, fixture.runtimeCalls, fixture.slotCalls, fixture.podCalls)
			}
			snapshot := fixture.published
			if !fixture.firstObservedAt.Before(got.Selection.ObservedAt) || fixture.lastObservedAt.Before(got.Selection.ObservedAt) {
				t.Fatalf("selected point %s outside Kubernetes observations %s and %s",
					got.Selection.ObservedAt, fixture.firstObservedAt, fixture.lastObservedAt)
			}
			if got.SnapshotID != snapshot.SnapshotID || got.SnapshotID == "runtime-1" || !snapshot.ValidFrom.Equal(got.Selection.ObservedAt) ||
				!snapshot.ValidThrough.Equal(got.Selection.ObservedAt) || got.Selection.ObservedAt.Nanosecond()%int(time.Millisecond) != 0 ||
				!snapshot.MeasuredAt.After(snapshot.ValidThrough) || len(got.Selection.InstanceIDs) != 1 || got.Selection.InstanceIDs[0] != "pod-a" ||
				!strings.Contains(string(snapshot.Data), `"slotEpoch":"2"`) ||
				!strings.Contains(string(snapshot.Data), `"runtimeStateVersion":"runtime-rv"`) {
				t.Fatalf("unexpected published snapshot: %+v (%s)", snapshot, snapshot.Data)
			}
		})
	}
}

func TestSamplerRejectsInvalidDeploymentObservations(t *testing.T) {
	for _, test := range []struct {
		name   string
		read   int
		mutate func(*kubeobserve.RoutedDeploymentObservation)
	}{
		{"missing opening time", 1, func(o *kubeobserve.RoutedDeploymentObservation) { o.ObservedAt = time.Time{} }},
		{"stale opening time", 1, func(o *kubeobserve.RoutedDeploymentObservation) { o.ObservedAt = o.ObservedAt.Add(-time.Second) }},
		{"future opening time", 1, func(o *kubeobserve.RoutedDeploymentObservation) { o.ObservedAt = o.ObservedAt.Add(time.Hour) }},
		{"missing closing time", 2, func(o *kubeobserve.RoutedDeploymentObservation) { o.ObservedAt = time.Time{} }},
		{"stale closing time", 2, func(o *kubeobserve.RoutedDeploymentObservation) { o.ObservedAt = o.ObservedAt.Add(-time.Second) }},
		{"future closing time", 2, func(o *kubeobserve.RoutedDeploymentObservation) { o.ObservedAt = o.ObservedAt.Add(time.Hour) }},
		{"different ServiceAccount UID", 2, func(o *kubeobserve.RoutedDeploymentObservation) { o.ServiceAccountUID = "sa-next" }},
		{"different Deployment version", 2, func(o *kubeobserve.RoutedDeploymentObservation) { o.DeploymentResourceVersion = "deploy-next" }},
		{"different ReplicaSet UID", 2, func(o *kubeobserve.RoutedDeploymentObservation) { o.ReplicaSetUID = "rs-next" }},
		{"different ReplicaSet version", 2, func(o *kubeobserve.RoutedDeploymentObservation) { o.ReplicaSetResourceVersion = "rs-next" }},
		{"missing opening Pod list version on first read", 1, func(o *kubeobserve.RoutedDeploymentObservation) { o.OpeningPodListVersion = "" }},
		{"missing closing Pod list version on first read", 1, func(o *kubeobserve.RoutedDeploymentObservation) { o.ClosingPodListVersion = "" }},
		{"missing opening Pod list version on second read", 2, func(o *kubeobserve.RoutedDeploymentObservation) { o.OpeningPodListVersion = "" }},
		{"missing closing Pod list version on second read", 2, func(o *kubeobserve.RoutedDeploymentObservation) { o.ClosingPodListVersion = "" }},
		{"different Ready Pod version", 2, func(o *kubeobserve.RoutedDeploymentObservation) {
			o.Cohort[0].ResourceVersion = "rv-next"
			o.Pods[0].ResourceVersion = "rv-next"
		}},
		{"different Ready Pod UID", 2, func(o *kubeobserve.RoutedDeploymentObservation) {
			o.Cohort[0].UID = "pod-next"
			o.Pods[0].UID = "pod-next"
		}},
		{"different container", 2, func(o *kubeobserve.RoutedDeploymentObservation) {
			o.Pods[0].Container.ContainerID = "containerd://next"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, config, request := newSampleFixture(t)
			fixture.mutateObservation = func(read int, result *kubeobserve.RoutedDeploymentObservation) {
				if read == test.read {
					test.mutate(result)
				}
			}
			sampler, err := New(config, fixture, fixture, fixture, fixture, fixture)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := sampler.Sample(t.Context(), request); !errors.Is(err, ErrUnavailable) ||
				fixture.podCalls != test.read || fixture.published != nil {
				t.Fatalf("invalid Kubernetes observation reached publication: reads=%d, published=%v, err=%v",
					fixture.podCalls, fixture.published != nil, err)
			}
		})
	}
}

func TestSamplerWindowProvesTheSelectedPointExactlyOnce(t *testing.T) {
	fixture, config, request := newSampleFixture(t)
	sampler, err := New(config, fixture, fixture, fixture, fixture, fixture)
	if err != nil {
		t.Fatal(err)
	}
	window, err := sampler.BeginSample(t.Context(), request)
	if err != nil || window.ID == "" || fixture.podCalls != 1 || fixture.slotCalls != 1 ||
		fixture.runtimeCalls != 0 || fixture.published != nil || window.ExpiresAt.Sub(window.NotBefore) != WindowLifetime {
		t.Fatalf("first observation window = %+v, %v", window, err)
	}
	// This models a probe that completes after BeginSample. The controller can
	// pick this exact point after receiving the active route snapshot.
	at := window.NotBefore.Add(time.Millisecond)
	if !wait(t.Context(), time.Until(at)) {
		t.Fatal("could not reach the selected millisecond")
	}
	wrongRequest := request
	wrongRequest.Replicas++
	if _, err := sampler.FinishSample(t.Context(), wrongRequest, window.ID, at); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("different requested replica count could finish a window: %v", err)
	}
	for _, outside := range []time.Time{window.NotBefore.Add(-time.Millisecond), time.Now().UTC().Truncate(time.Millisecond).Add(time.Second)} {
		if _, err := sampler.FinishSample(t.Context(), request, window.ID, outside); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("point outside the physical bracket could finish the window: %v", err)
		}
	}
	if fixture.runtimeCalls != 0 || fixture.published != nil {
		t.Fatal("an invalid finish reached evidence dependencies")
	}
	observation, err := sampler.FinishSample(t.Context(), request, window.ID, at)
	if err != nil || !observation.Selection.ObservedAt.Equal(at) || fixture.published == nil ||
		!fixture.published.ValidFrom.Equal(at) || !fixture.published.ValidThrough.Equal(at) ||
		observation.SnapshotID != fixture.published.SnapshotID || fixture.podCalls != 2 || fixture.slotCalls != 2 {
		t.Fatalf("selected observation = %+v, %v, snapshot %+v", observation, err, fixture.published)
	}
	if _, err := sampler.FinishSample(t.Context(), request, window.ID, at); !errors.Is(err, ErrUnavailable) || fixture.podCalls != 2 {
		t.Fatalf("a consumed bracket could be reused: %v", err)
	}
}

func TestSamplerWindowRequiresThePublishedNativeSnapshotID(t *testing.T) {
	fixture, config, request := newSampleFixture(t)
	sampler, err := New(config, fixture, fixture, fixture, fixture, fixture)
	if err != nil {
		t.Fatal(err)
	}
	finish := func(source string) (Observation, string, time.Time, error) {
		window, err := sampler.BeginSample(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		if !wait(t.Context(), time.Until(window.NotBefore)) {
			t.Fatal("could not reach the common observation time")
		}
		observation, err := sampler.FinishSampleFrom(t.Context(), request, window.ID, window.NotBefore, source)
		return observation, window.ID, window.NotBefore, err
	}
	observation, windowID, at, err := finish("different-runtime-receipt")
	if !errors.Is(err, ErrUnavailable) || observation.SnapshotID != "" || fixture.published != nil {
		t.Fatalf("wrong native receipt was bound to the slot: %+v, %v", observation, err)
	}
	if _, err := sampler.FinishSampleFrom(t.Context(), request, windowID, at, "runtime-1"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("the failed window could be reused: %v", err)
	}
	observation, _, at, err = finish("runtime-1")
	if err != nil || fixture.published == nil || observation.SnapshotID != fixture.published.SnapshotID ||
		observation.SnapshotID == "runtime-1" || !observation.Selection.ObservedAt.Equal(at) {
		t.Fatalf("exact native receipt could not be bound: %+v, %v", observation, err)
	}
}

func TestSamplerWindowDoesNotPublishAfterTheNativeOrRuntimeProofChanges(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*sampleFixture)
	}{
		{"entire deployment bracket", func(f *sampleFixture) { f.unstablePod = true }},
		{"applied edit", func(f *sampleFixture) { f.unstableEpoch = true }},
		{"runtime interval", func(f *sampleFixture) { f.oldSnapshot = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, config, request := newSampleFixture(t)
			sampler, err := New(config, fixture, fixture, fixture, fixture, fixture)
			if err != nil {
				t.Fatal(err)
			}
			window, err := sampler.BeginSample(t.Context(), request)
			if err != nil || !wait(t.Context(), time.Until(window.NotBefore)) {
				t.Fatalf("beginning sample = %+v, %v", window, err)
			}
			test.edit(fixture)
			if _, err := sampler.FinishSample(t.Context(), request, window.ID, window.NotBefore); !errors.Is(err, ErrUnavailable) || fixture.published != nil {
				t.Fatalf("changed proof reached publication: %v", err)
			}
			if _, ok := sampler.windows[window.ID]; ok {
				t.Fatal("a consumed window remained available after failed sampling")
			}
		})
	}
}

func TestSamplerBoundsAndExpiresPendingWindows(t *testing.T) {
	fixture, config, request := newSampleFixture(t)
	sampler, err := New(config, fixture, fixture, fixture, fixture, fixture)
	if err != nil {
		t.Fatal(err)
	}
	var oldest Window
	for index := range maxWindows {
		window, err := sampler.BeginSample(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		if index == 0 {
			oldest = window
		}
	}
	if _, err := sampler.BeginSample(t.Context(), request); !errors.Is(err, ErrUnavailable) || len(sampler.windows) != maxWindows {
		t.Fatalf("pending window limit: %v, %d windows", err, len(sampler.windows))
	}
	window := sampler.windows[oldest.ID]
	window.expiresAt = time.Now().Add(-time.Millisecond)
	sampler.windows[oldest.ID] = window
	if _, err := sampler.FinishSample(t.Context(), request, oldest.ID, oldest.NotBefore); !errors.Is(err, ErrUnavailable) ||
		len(sampler.windows) != maxWindows-1 || fixture.runtimeCalls != 0 {
		t.Fatalf("expired sampling window was usable: %v", err)
	}
	if _, err := sampler.BeginSample(t.Context(), request); err != nil || len(sampler.windows) != maxWindows {
		t.Fatalf("expired window blocked another begin: %v", err)
	}
}

type sampleFixture struct {
	t                                                                                    *testing.T
	edit                                                                                 routeledger.SlotEdit
	config                                                                               Config
	slotCalls, podCalls, runtimeCalls                                                    int
	unstablePod, unstableEpoch, wrongContainer, oldSnapshot, assertedEpoch, wrongBinding bool
	unstableNonReadyPod                                                                  bool
	firstObservedAt, lastObservedAt                                                      time.Time
	mutateObservation                                                                    func(int, *kubeobserve.RoutedDeploymentObservation)
	replicas                                                                             int32
	published                                                                            *effectreadback.WorkloadSnapshot
}

var samplingDigest = "sha256:" + strings.Repeat("a", 64)

func newSampleFixture(t *testing.T) (*sampleFixture, Config, Request) {
	address := store.Address{AccountID: "tenant", ProjectID: "project", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}
	scope := routeledger.Scope{InstallationID: "install", TargetID: "route", Address: address, RouteID: "endpoint", RouteVersion: "v1"}
	config := Config{Route: scope, Workload: workloadfence.Key{InstallationID: "install", Address: address, OwnerID: "writer-b", TargetID: "slot-b"},
		Deployment:       workloadfence.Object{ClusterID: "cluster", Namespace: "tenant", NamespaceUID: "ns", Name: "deployment-b", UID: "deploy-b"},
		EvidenceTargetID: "slot-a", ComponentID: "web", ServiceAccountUID: "sa", Timeout: time.Second}
	targets := []store.FenceTarget{{Kind: "routes", TargetID: scope.TargetID}, {Kind: "workloads", TargetID: "slot-a"}, {Kind: "workloads", TargetID: "slot-b"}}
	_, digest, ok := store.CanonicalFenceTargets(targets)
	if !ok {
		t.Fatal("invalid fixture target list")
	}
	fence := routeledger.Fence{Generation: 3, Revision: 4, TargetsDigest: digest, ControllerID: "controller"}
	edit := routeledger.SlotEdit{Fence: fence, Epoch: 2, Change: routeledger.SlotChange{TargetID: "slot-b", CommandID: "write", ChangeDigest: samplingDigest, PreviousEpoch: 1},
		Slot: routeledger.DeploymentSlot{TargetID: "slot-b", ClusterID: "cluster", NamespaceUID: "ns", DeploymentUID: "deploy-b"}}
	return &sampleFixture{t: t, config: config, edit: edit, replicas: 1}, config, Request{Fence: fence, ProtectedTargets: targets, Replicas: 1}
}

func (f *sampleFixture) ReadAppliedSlot(_ context.Context, scope routeledger.Scope, fence routeledger.Fence, target string) (routeledger.SlotEdit, error) {
	f.slotCalls++
	if scope != f.config.Route || fence != f.edit.Fence || target != f.config.Workload.TargetID {
		f.t.Fatal("wrong scope for applied slot")
	}
	edit := f.edit
	if f.unstableEpoch && f.slotCalls == 2 {
		edit.Epoch++
		edit.Change.PreviousEpoch++
	}
	return edit, nil
}

func (f *sampleFixture) ReadWorkloadPlan(_ context.Context, query effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error) {
	return &effectreadback.WorkloadPlan{Scope: query.Scope, Target: store.FenceTarget{Kind: "workloads", TargetID: "slot-b"},
		ComponentID: query.ComponentID, ClusterID: "cluster", NamespaceUID: "ns", ServiceAccountUID: "sa",
		ProfileID: "profile", ProfileDigest: samplingDigest, LaunchPlanDigest: samplingDigest,
		Bindings: []statusevidence.Binding{{Kind: "secret", ID: "ise-0123456789abcdefg", Version: "1", Slot: "KEY"}}}, nil
}

func (f *sampleFixture) Observe(_ context.Context, query kubeobserve.RoutedDeploymentQuery) (kubeobserve.RoutedDeploymentObservation, error) {
	f.podCalls++
	if !strings.HasPrefix(query.CommandMarker, "cmd-") || query.Annotations[deploymentrender.ProfileAnnotation] != "profile" ||
		query.Annotations[deploymentrender.RevisionAnnotation] != "4" || query.Replicas != f.replicas {
		f.t.Fatalf("wrong observation constraints: %+v", query)
	}
	pod := kubeobserve.RoutedDeploymentPod{Pod: kubeobserve.Pod{Name: "pod", UID: "pod-a", ResourceVersion: "rv-1"},
		Container: kubeobserve.ContainerStatus{Name: "app", ContainerID: "containerd://instance"}}
	if f.unstablePod && f.podCalls == 2 {
		pod.ResourceVersion = "rv-2"
		pod.Container.ContainerID = "containerd://new-instance"
	}
	cohort := []kubeobserve.RoutedDeploymentPodVersion{
		{Name: pod.Name, UID: pod.UID, ResourceVersion: pod.ResourceVersion, Ready: true},
	}
	if f.replicas == 3 {
		cohort = append(cohort,
			kubeobserve.RoutedDeploymentPodVersion{Name: "pod-b", UID: "pod-b", ResourceVersion: "rv-1"},
			kubeobserve.RoutedDeploymentPodVersion{Name: "pod-c", UID: "pod-c", ResourceVersion: "rv-1"},
		)
		if f.unstableNonReadyPod && f.podCalls == 2 {
			cohort[1].ResourceVersion = "rv-2"
		}
	}
	observation := kubeobserve.RoutedDeploymentObservation{ClusterID: "cluster", NamespaceUID: "ns", ServiceAccountUID: "sa", DeploymentUID: "deploy-b",
		DeploymentResourceVersion: "deploy-rv", ReplicaSetUID: "rs", ReplicaSetResourceVersion: "rs-rv",
		OpeningPodListVersion: "list-open", ClosingPodListVersion: "list-close",
		Cohort: cohort, Pods: []kubeobserve.RoutedDeploymentPod{pod}, ObservedAt: time.Now().UTC()}
	if f.mutateObservation != nil {
		f.mutateObservation(f.podCalls, &observation)
	}
	if f.podCalls == 1 {
		f.firstObservedAt = observation.ObservedAt
	}
	f.lastObservedAt = observation.ObservedAt
	return observation, nil
}

func (f *sampleFixture) ReadWorkloadSnapshot(_ context.Context, query effectreadback.WorkloadSnapshotQuery) (*effectreadback.WorkloadSnapshot, error) {
	f.runtimeCalls++
	if f.runtimeCalls == 1 {
		return nil, effectreadback.ErrWorkloadSnapshotPending
	}
	if query.TargetID != "slot-a" || query.Scope.AssignmentGeneration != 3 || query.Scope.SpecRevision != 4 ||
		len(query.InstanceIDs) != 1 || query.InstanceIDs[0] != "pod-a" {
		f.t.Fatalf("wrong runtime selector: %+v", query)
	}
	container, binding, epoch := "containerd://instance", "1", ""
	at := query.ObservedAt
	if f.wrongContainer {
		container = "containerd://other"
	}
	if f.wrongBinding {
		binding = "2"
	}
	if f.assertedEpoch {
		epoch = `"slotEpoch":"2",`
	}
	if f.oldSnapshot {
		at = at.Add(-time.Millisecond)
	}
	raw := fmt.Sprintf(`{"clusterId":"cluster","namespaceUid":"ns","resourceVersion":"runtime-list-rv",%s"instances":[{
		"instanceId":"pod-a","podUid":"pod-a","podResourceVersion":"rv-1","workloadUid":"deploy-b","nodeUid":"node",
		"containerId":%q,"runtimeStateVersion":"runtime-rv","generation":"3","revision":"4","ready":true,"imageDigest":%q,
		"runtimeImageDigest":%q,"appliedFingerprint":%q,"launchPlanDigest":%q,"profileId":"profile",
		"platform":{"os":"linux","architecture":"amd64","variant":""},
		"bindings":[{"kind":"secret","id":"ise-0123456789abcdefg","version":%q,"slot":"KEY"}]}]}`,
		epoch, container, samplingDigest, samplingDigest, samplingDigest, samplingDigest, binding)
	return &effectreadback.WorkloadSnapshot{WorkloadSelection: query.WorkloadSelection, SnapshotID: "runtime-1",
		MeasuredAt: time.Now(), ValidFrom: at.Add(-time.Millisecond), ValidThrough: at, Data: json.RawMessage(raw)}, nil
}

func (f *sampleFixture) PublishWorkloadSnapshot(_ context.Context, snapshot effectreadback.WorkloadSnapshot) error {
	f.published = &snapshot
	return nil
}
