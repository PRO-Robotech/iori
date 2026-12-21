// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOrdinaryFactsPreserveLegacyRuntimeFingerprintAndDisclosure(t *testing.T) {
	observation := ordinaryFactsFixture()
	facts, err := observation.OrdinaryFacts()
	if err != nil {
		t.Fatal(err)
	}
	// This is the JSON hashed by ordinarySnapshotInstance before the
	// fingerprint moved to the infrastructure observer.
	const legacy = `{"PodShapeDigest":"shape-a","App":{"Name":"app","Image":"app:approved","ImageID":"app-manifest",` +
		`"ContainerID":"containerd://app-a","Ready":true,"RestartCount":1,"State":"running","RunningSince":"2026-12-05T00:00:00Z","Termination":null},` +
		`"Init":[{"Name":"init-one","Image":"init:approved","ImageID":"init-manifest","ContainerID":"containerd://init-a",` +
		`"Ready":true,"RestartCount":0,"State":"terminated","RunningSince":null,"Termination":{"ContainerID":"containerd://init-a",` +
		`"ExitCode":0,"Reason":"completed-init-one","StartedAt":"2026-12-04T23:59:59Z","FinishedAt":"2026-12-05T00:00:00Z"}},` +
		`{"Name":"init-two","Image":"init:approved","ImageID":"init-manifest","ContainerID":"containerd://init-b",` +
		`"Ready":true,"RestartCount":0,"State":"terminated","RunningSince":null,"Termination":{"ContainerID":"containerd://init-b",` +
		`"ExitCode":0,"Reason":"completed-init-two","StartedAt":"2026-12-04T23:59:59Z","FinishedAt":"2026-12-05T00:00:00Z"}}]}`
	want := OrdinaryDeploymentFacts{
		ClusterID: "cluster-a", NamespaceUID: "namespace-a", ServiceAccountUID: "sa-a", DeploymentUID: "deployment-a",
		DeploymentResourceVersion: "deploy-84", ReplicaSetUID: "rs-a", ReplicaSetResourceVersion: "rs-85",
		OpeningPodListVersion: "pods-86", ClosingPodListVersion: "pods-92",
		Cohort: []OrdinaryPodFact{
			{UID: "pod-uid-a", ResourceVersion: "pod-81", Ready: true, NodeUID: "node-a",
				ContainerID: "containerd://app-a", RuntimeStateVersion: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(legacy)))},
			{UID: "pod-uid-b", ResourceVersion: "pod-82", Ready: false},
		},
	}
	if !reflect.DeepEqual(facts, want) {
		t.Fatalf("facts = %+v, want %+v", facts, want)
	}
	_, object := installationFenceScope()
	if !facts.Matches(object, "sa-a", 2) {
		t.Fatal("complete mixed-readiness cohort did not match its pinned Deployment")
	}

	raw, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	topFields := []string{"ClosingPodListVersion", "ClusterID", "Cohort", "DeploymentResourceVersion", "DeploymentUID",
		"NamespaceUID", "OpeningPodListVersion", "ReplicaSetResourceVersion", "ReplicaSetUID", "ServiceAccountUID"}
	if got := slices.Sorted(maps.Keys(envelope)); !slices.Equal(got, topFields) {
		t.Fatalf("published fields = %v, want %v", got, topFields)
	}
	var cohort []map[string]json.RawMessage
	if err := json.Unmarshal(envelope["Cohort"], &cohort); err != nil || len(cohort) != 2 {
		t.Fatalf("published cohort = %s, error = %v", envelope["Cohort"], err)
	}
	wantFields := [][]string{
		{"ContainerID", "NodeUID", "Ready", "ResourceVersion", "RuntimeStateVersion", "UID"},
		{"Ready", "ResourceVersion", "UID"},
	}
	for i, member := range cohort {
		if got := slices.Sorted(maps.Keys(member)); !slices.Equal(got, wantFields[i]) {
			t.Fatalf("published fields for cohort member %d = %v, want %v", i, got, wantFields[i])
		}
	}

	for _, tc := range []struct {
		name string
		edit func(*RoutedDeploymentPod)
	}{
		{"different admitted Pod shape", func(p *RoutedDeploymentPod) { p.PodShapeDigest = "shape-b" }},
		{"changed app restart count", func(p *RoutedDeploymentPod) { p.Container.RestartCount++ }},
		{"changed last init status", func(p *RoutedDeploymentPod) { p.InitContainerStatuses[1].Termination.Reason = "different" }},
		{"reordered init attempts", func(p *RoutedDeploymentPod) { slices.Reverse(p.InitContainerStatuses) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := ordinaryFactsFixture()
			tc.edit(&changed.Pods[0])
			got, err := changed.OrdinaryFacts()
			if err != nil || got.Cohort[0].RuntimeStateVersion == facts.Cohort[0].RuntimeStateVersion {
				t.Fatalf("changed runtime evidence returned %+v, error = %v", got, err)
			}
		})
	}
}

func TestOrdinaryFactsRejectInconsistentReadySubset(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*RoutedDeploymentObservation)
	}{
		{"missing Ready witness", func(o *RoutedDeploymentObservation) { o.Pods = nil }},
		{"extra Ready witness", func(o *RoutedDeploymentObservation) { o.Pods = append(o.Pods, o.Pods[0]) }},
		{"different Pod name", func(o *RoutedDeploymentObservation) { o.Pods[0].Name += "-replacement" }},
		{"different Pod UID", func(o *RoutedDeploymentObservation) { o.Pods[0].UID += "-replacement" }},
		{"different Pod resource version", func(o *RoutedDeploymentObservation) { o.Pods[0].ResourceVersion += "-changed" }},
		{"witness attached to NotReady member", func(o *RoutedDeploymentObservation) {
			o.Cohort[0].Ready, o.Cohort[1].Ready = false, true
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observation := ordinaryFactsFixture()
			tc.edit(&observation)
			got, err := observation.OrdinaryFacts()
			if !errors.Is(err, ErrInvalidResponse) || !reflect.DeepEqual(got, OrdinaryDeploymentFacts{}) {
				t.Fatalf("inconsistent cohort returned %+v, error = %v", got, err)
			}
		})
	}
}

func TestOrdinaryDeploymentFactsMatchesRequiresCompleteBoundCohort(t *testing.T) {
	_, object := installationFenceScope()
	for _, tc := range []struct {
		name string
		edit func(*OrdinaryDeploymentFacts)
	}{
		{"foreign cluster", func(f *OrdinaryDeploymentFacts) { f.ClusterID = "other-cluster" }},
		{"replacement Namespace", func(f *OrdinaryDeploymentFacts) { f.NamespaceUID = "other-namespace" }},
		{"replacement ServiceAccount", func(f *OrdinaryDeploymentFacts) { f.ServiceAccountUID = "other-sa" }},
		{"replacement Deployment", func(f *OrdinaryDeploymentFacts) { f.DeploymentUID = "other-deploy" }},
		{"missing ReplicaSet UID", func(f *OrdinaryDeploymentFacts) { f.ReplicaSetUID = "" }},
		{"invalid Deployment resource version", func(f *OrdinaryDeploymentFacts) { f.DeploymentResourceVersion = "invalid\nversion" }},
		{"missing ReplicaSet resource version", func(f *OrdinaryDeploymentFacts) { f.ReplicaSetResourceVersion = "" }},
		{"missing opening list version", func(f *OrdinaryDeploymentFacts) { f.OpeningPodListVersion = "" }},
		{"missing closing list version", func(f *OrdinaryDeploymentFacts) { f.ClosingPodListVersion = "" }},
		{"partial cohort", func(f *OrdinaryDeploymentFacts) { f.Cohort = f.Cohort[:1] }},
		{"no Ready member", func(f *OrdinaryDeploymentFacts) {
			p := f.Cohort[0]
			f.Cohort[0] = OrdinaryPodFact{UID: p.UID, ResourceVersion: p.ResourceVersion}
		}},
		{"duplicate Pod UID", func(f *OrdinaryDeploymentFacts) { f.Cohort[1].UID = f.Cohort[0].UID }},
		{"missing Pod UID", func(f *OrdinaryDeploymentFacts) { f.Cohort[1].UID = "" }},
		{"missing Pod resource version", func(f *OrdinaryDeploymentFacts) { f.Cohort[1].ResourceVersion = "" }},
		{"Ready Pod without Node UID", func(f *OrdinaryDeploymentFacts) { f.Cohort[0].NodeUID = "" }},
		{"Ready Pod with malformed container ID", func(f *OrdinaryDeploymentFacts) { f.Cohort[0].ContainerID = "containerd" }},
		{"Ready Pod with malformed runtime digest", func(f *OrdinaryDeploymentFacts) {
			f.Cohort[0].RuntimeStateVersion = "sha256:" + strings.Repeat("G", 64)
		}},
		{"NotReady Pod with Node UID", func(f *OrdinaryDeploymentFacts) { f.Cohort[1].NodeUID = f.Cohort[0].NodeUID }},
		{"NotReady Pod with container ID", func(f *OrdinaryDeploymentFacts) { f.Cohort[1].ContainerID = f.Cohort[0].ContainerID }},
		{"NotReady Pod with runtime digest", func(f *OrdinaryDeploymentFacts) {
			f.Cohort[1].RuntimeStateVersion = f.Cohort[0].RuntimeStateVersion
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts, err := ordinaryFactsFixture().OrdinaryFacts()
			if err != nil {
				t.Fatal(err)
			}
			tc.edit(&facts)
			if facts.Matches(object, "sa-a", 2) {
				t.Fatalf("accepted incomplete or foreign facts: %+v", facts)
			}
		})
	}
	facts, err := ordinaryFactsFixture().OrdinaryFacts()
	if err != nil {
		t.Fatal(err)
	}
	for _, replicas := range []int32{-1, 0, 1, 3, maxPods + 1} {
		if facts.Matches(object, "sa-a", replicas) {
			t.Fatalf("matched a cohort of %d members against %d expected replicas", len(facts.Cohort), replicas)
		}
	}
}

func TestOrdinaryCandidateUIDsRequireReadyNonDeletingPodsWithBoundServiceAccount(t *testing.T) {
	ready := routedPod("ready-pod")
	deleting := strings.Replace(routedPod("deleting-pod"), `"metadata":{`, `"metadata":{"deletionTimestamp":"2026-12-05T00:00:01Z",`, 1)
	foreign := strings.Replace(routedPod("foreign-pod"), `"serviceAccountName":"app-a"`, `"serviceAccountName":"other-account"`, 1)
	notReady := routedNotReadyPod("pending-pod", PodPending)
	unknown := routedPodWithStatus("unknown-pod", `{"phase":"Running","conditions":[{"type":"Ready","status":"Unknown"}]}`)
	for _, tc := range []struct {
		name, secondVersion string
		want                []UID
		wantErr             error
	}{
		{name: "complete snapshot", secondVersion: "list-80", want: []UID{"uid-ready-pod"}},
		{name: "inconsistent continuation", secondVersion: "list-81", wantErr: ErrInvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader, requests := routedDeploymentTestReader(t, []routedDeploymentResponse{
				{path: routedPodsPath, body: listBody("list-80", "next", ready, notReady)},
				{path: routedPodsPath, body: listBody(tc.secondVersion, "", deleting, foreign, unknown), next: "next"},
			})
			got, err := reader.CandidateUIDs(t.Context())
			if !slices.Equal(got, tc.want) || !errors.Is(err, tc.wantErr) || requests.Load() != 2 {
				t.Fatalf("candidates = %v, error = %v, requests = %d, want candidates %v and error %v",
					got, err, requests.Load(), tc.want, tc.wantErr)
			}
		})
	}
}

func ordinaryFactsFixture() RoutedDeploymentObservation {
	started := time.Date(2026, time.December, 5, 0, 0, 0, 0, time.UTC)
	initStarted := started.Add(-time.Second)
	var exit int32
	init := func(name, id string) ContainerStatus {
		return ContainerStatus{Name: name, Image: "init:approved", ImageID: "init-manifest", ContainerID: id, Ready: true,
			State: ContainerTerminated, Termination: &ContainerTermination{
				ContainerID: id, ExitCode: &exit, Reason: "completed-" + name, StartedAt: &initStarted, FinishedAt: &started,
			}}
	}
	return RoutedDeploymentObservation{
		ClusterID: "cluster-a", NamespaceUID: "namespace-a", ServiceAccountUID: "sa-a", DeploymentUID: "deployment-a",
		DeploymentResourceVersion: "deploy-84", ReplicaSetUID: "rs-a", ReplicaSetResourceVersion: "rs-85",
		OpeningPodListVersion: "pods-86", ClosingPodListVersion: "pods-92", ObservedAt: started,
		Cohort: []RoutedDeploymentPodVersion{
			{Name: "internal-pod-name-a", UID: "pod-uid-a", ResourceVersion: "pod-81", Ready: true},
			{Name: "internal-pod-name-b", UID: "pod-uid-b", ResourceVersion: "pod-82", Ready: false},
		},
		Pods: []RoutedDeploymentPod{
			{Pod: Pod{Name: "internal-pod-name-a", UID: "pod-uid-a", ResourceVersion: "pod-81", NodeName: "internal-node-name",
				Phase: PodRunning, Ready: ReadyTrue,
				InitContainerStatuses: []ContainerStatus{init("init-one", "containerd://init-a"), init("init-two", "containerd://init-b")}},
				Container: ContainerStatus{Name: "app", Image: "app:approved", ImageID: "app-manifest", ContainerID: "containerd://app-a",
					Ready: true, RestartCount: 1, State: ContainerRunning, RunningSince: &started},
				NodeUID: "node-a", PodShapeDigest: "shape-a"},
		},
	}
}
