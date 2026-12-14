// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	routedReplicaSetsPath = "/apis/apps/v1/namespaces/account-a/replicasets"
	routedPodsPath        = "/api/v1/namespaces/account-a/pods"
	routedCommand         = "cmd-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	routedOldCommand      = "cmd-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	routedAnnotation      = "iori.pro-robotech.io/launch-plan-digest"
	routedMain            = `{"name":"app","image":"example.com/app:stable","command":["/launcher"],"args":["--","serve"]}`
)

func TestRoutedDeploymentObservesStableCurrentReadyPods(t *testing.T) {
	responses := routedDeploymentFixture()
	reader, requests := routedDeploymentTestReader(t, responses)
	got, err := reader.Observe(t.Context(), routedDeploymentTestQuery())
	if err != nil || got.ClusterID != "cluster-a" || got.NamespaceUID != "namespace-a" ||
		got.ServiceAccountUID != "sa-a" ||
		got.DeploymentUID != "deployment-a" || got.DeploymentResourceVersion != "deployment-version" ||
		got.ReplicaSetUID != "current-uid" || got.ReplicaSetResourceVersion != "current-version" ||
		got.OpeningPodListVersion != "pods-list-a" || got.ClosingPodListVersion != "pods-list-b" ||
		len(got.Pods) != 2 || int(requests.Load()) != len(responses) {
		t.Fatalf("observation = %+v, requests = %d, error = %v", got, requests.Load(), err)
	}
	if got.Pods[0].Name != "pod-a" || got.Pods[0].UID != "uid-pod-a" || got.Pods[0].ResourceVersion != "rv-pod-a" ||
		got.Pods[0].NodeName != "node-a" || got.Pods[0].Container.ContainerID != "containerd://pod-a" ||
		got.Pods[1].Name != "pod-b" || got.Pods[0].Pod.Namespace != "account-a" {
		t.Fatalf("ready Pods = %+v", got.Pods)
	}
}

func TestRoutedDeploymentObservesStablePartialReadyCohort(t *testing.T) {
	responses := routedDeploymentFixtureForPods(1, routedPod("pod-c"),
		routedNotReadyPod("pod-a", PodPending), routedNotReadyPod("pod-b", PodRunning))
	reader, requests := routedDeploymentTestReader(t, responses)
	query := routedDeploymentTestQuery()
	query.Replicas = 3
	got, err := reader.Observe(t.Context(), query)
	if err != nil || int(requests.Load()) != len(responses) {
		t.Fatalf("observation = %+v, requests = %d, error = %v", got, requests.Load(), err)
	}
	want := []RoutedDeploymentPodVersion{
		{Name: "pod-a", UID: "uid-pod-a", ResourceVersion: "rv-pod-a"},
		{Name: "pod-b", UID: "uid-pod-b", ResourceVersion: "rv-pod-b"},
		{Name: "pod-c", UID: "uid-pod-c", ResourceVersion: "rv-pod-c", Ready: true},
	}
	if !slices.Equal(got.Cohort, want) {
		t.Fatalf("cohort = %+v, want %+v", got.Cohort, want)
	}
	if len(got.Pods) != 1 || got.Pods[0].Name != "pod-c" || got.Pods[0].Container.ContainerID != "containerd://pod-c" {
		t.Fatalf("Ready pods = %+v", got.Pods)
	}
}

func TestOrdinaryLiveVetoReadsOnlyAnExactStableZeroReadyCohort(t *testing.T) {
	const originalImage = "example.com/app:stable"
	manifest := "example.com/app@sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		name     string
		ordinary bool
		index    int
		from, to string
		want     bool
	}{
		{name: "ordinary settled zero Ready", ordinary: true, want: true},
		{name: "routed zero Ready"},
		{name: "Deployment command changed", ordinary: true, index: 2, from: routedCommand, to: routedOldCommand},
		{name: "Deployment generation not observed", ordinary: true, index: 2, from: `"observedGeneration":4`, to: `"observedGeneration":3`},
		{name: "ReplicaSet readiness disagrees", ordinary: true, index: 4, from: `"readyReplicas":0`, to: `"readyReplicas":1`},
		{name: "Pod readiness unknown", ordinary: true, index: 5, from: `"status":"False"`, to: `"status":"Unknown"`},
		{name: "Pod version changes at closing read", ordinary: true, index: 7, from: `"rv-pod-b"`, to: `"changed"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responses := routedDeploymentFixtureForPods(0, routedNotReadyPod("pod-a", PodRunning), routedNotReadyPod("pod-b", PodRunning))
			if tc.from != "" {
				body := responses[tc.index].body
				responses[tc.index].body = strings.Replace(body, tc.from, tc.to, 1)
				if body == responses[tc.index].body {
					t.Fatal("fixture did not change")
				}
			}
			for i := range responses {
				// Kubernetes can omit zero-valued readiness counts. The reader
				// must still require each Pod's explicit False condition.
				body := strings.ReplaceAll(responses[i].body, `,"readyReplicas":0`, "")
				responses[i].body = strings.ReplaceAll(body, originalImage, manifest)
			}
			reader, requests := routedDeploymentTestReader(t, responses)
			query := routedDeploymentTestQuery()
			query.ManifestReference, query.AllowZeroReady = manifest, tc.ordinary
			got, err := reader.Observe(t.Context(), query)
			if tc.want {
				if err != nil || int(requests.Load()) != len(responses) || len(got.Pods) != 0 || len(got.Cohort) != 2 ||
					got.Cohort[0].UID != "uid-pod-a" || got.Cohort[0].Ready || got.Cohort[1].UID != "uid-pod-b" || got.Cohort[1].Ready {
					t.Fatalf("zero Ready cohort = %+v, requests = %d, error = %v", got, requests.Load(), err)
				}
			} else if !errors.Is(err, ErrUnavailable) || !reflect.DeepEqual(got, RoutedDeploymentObservation{}) {
				t.Fatalf("unverified cohort remained available: %+v, error = %v", got, err)
			}
		})
	}
}

func TestRoutedDeploymentChecksTheAdmittedRuntimeManifest(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	manifest := "example.com/app@" + digest
	wrong := "example.com/app@sha256:" + strings.Repeat("b", 64)
	for _, tt := range []struct {
		name, podImage, runtimeID string
		confirmed                 bool
	}{
		{"exact repository digest", manifest, manifest, true},
		{"CRI runtime prefix", manifest, "docker-pullable://" + manifest, true},
		{"config digest alone", manifest, digest, false},
		{"different repository for same digest", manifest, "mirror.example.com/app@" + digest, false},
		{"different manifest", manifest, wrong, false},
		{"tag in workload template", "example.com/app:stable", manifest, false},
		{"runtime ID missing", manifest, "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			replies := routedDeploymentFixture()
			for i := range replies {
				body := strings.ReplaceAll(replies[i].body, "example.com/app:stable", tt.podImage)
				replies[i].body = strings.ReplaceAll(body, `"containerID":`, fmt.Sprintf(`"imageID":%q,"containerID":`, tt.runtimeID))
			}
			reader, requests := routedDeploymentTestReader(t, replies)
			defer reader.CloseIdleConnections()
			query := routedDeploymentTestQuery()
			query.ManifestReference = manifest
			started := time.Now()
			observation, err := reader.Observe(t.Context(), query)
			if tt.confirmed {
				if err != nil || observation.ObservedAt.Before(started) || observation.ObservedAt.After(time.Now()) ||
					len(observation.Pods) != 2 || int(requests.Load()) != len(replies) {
					t.Fatalf("observation = %+v, requests = %d, error = %v", observation, requests.Load(), err)
				}
				return
			}
			if !errors.Is(err, ErrUnavailable) || !reflect.DeepEqual(observation, RoutedDeploymentObservation{}) {
				t.Fatalf("observation = %+v, error = %v", observation, err)
			}
		})
	}
}

func TestRoutedDeploymentRejectsChangedReadyMembership(t *testing.T) {
	firstReady := routedPod("pod-a")
	firstNotReady := routedNotReadyPod("pod-b", PodRunning)
	responses := routedDeploymentFixtureForPods(1, firstReady, firstNotReady)
	responses[7].body = strings.NewReplacer(firstReady, routedNotReadyPod("pod-a", PodRunning),
		firstNotReady, routedPod("pod-b")).Replace(responses[7].body)
	reader, _ := routedDeploymentTestReader(t, responses)
	got, err := reader.Observe(t.Context(), routedDeploymentTestQuery())
	if !errors.Is(err, ErrUnavailable) || !reflect.DeepEqual(got, RoutedDeploymentObservation{}) {
		t.Fatalf("observation = %+v, error = %v", got, err)
	}
}

func TestRoutedDeploymentRejectsUnconfirmedPartialReadyCohort(t *testing.T) {
	pending := routedNotReadyPod("pod-b", PodPending)
	for _, tc := range []struct {
		name     string
		index    int
		from, to string
	}{
		{name: "no positive Deployment readiness", index: 2, from: `"readyReplicas":1`, to: `"readyReplicas":0`},
		{name: "Deployment readiness exceeds desired", index: 2, from: `"readyReplicas":1`, to: `"readyReplicas":4`},
		{name: "ReplicaSet count differs from Deployment", index: 4, from: `"readyReplicas":1`, to: `"readyReplicas":2`},
		{name: "missing Pending pod", index: 5, from: pending, to: ""},
		{name: "extra current pod", index: 5, from: pending, to: pending + "," + routedNotReadyPod("pod-d", PodPending)},
		{name: "missing readiness", index: 5, from: `"type":"Ready"`, to: `"type":"Initialized"`},
		{name: "unknown readiness", index: 5, from: `"status":"False"`, to: `"status":"Unknown"`},
		{name: "unknown phase", index: 5, from: `"phase":"Pending"`, to: `"phase":"Unknown"`},
		{name: "former ReplicaSet owns NotReady pod", index: 5, from: "current-uid", to: "former-uid"},
		{name: "wrong launch marker on NotReady pod", index: 5, from: "plan-a", to: "plan-old"},
		{name: "wrong ServiceAccount on NotReady pod", index: 5, from: "app-a", to: "app-other"},
		{name: "host network on NotReady pod", index: 5, from: `"spec":{`, to: `"spec":{"hostNetwork":true,`},
		{name: "no Ready pods despite positive controller counts", index: 7, from: routedPod("pod-a"), to: routedNotReadyPod("pod-a", PodRunning)},
		{name: "NotReady pod changed version between lists", index: 7, from: "rv-pod-b", to: "rv-pod-new"},
		{name: "NotReady pod changed UID between lists", index: 7, from: "uid-pod-b", to: "uid-pod-new"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responses := routedDeploymentFixtureForPods(1, routedPod("pod-a"), routedNotReadyPod("pod-c", PodRunning), pending)
			body := responses[tc.index].body
			responses[tc.index].body = strings.Replace(body, tc.from, tc.to, 1)
			if body == responses[tc.index].body {
				t.Fatal("fixture did not change")
			}
			reader, _ := routedDeploymentTestReader(t, responses)
			query := routedDeploymentTestQuery()
			query.Replicas = 3
			got, err := reader.Observe(t.Context(), query)
			if !errors.Is(err, ErrUnavailable) || !reflect.DeepEqual(got, RoutedDeploymentObservation{}) {
				t.Fatalf("observation = %+v, error = %v", got, err)
			}
		})
	}
}

func TestRoutedDeploymentRejectsUnconfirmedCurrentPopulation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		index    int
		from, to string
	}{
		{name: "namespace lifetime", index: 0, from: "namespace-a", to: "namespace-recreated"},
		{name: "recreated ServiceAccount", index: 1, from: "sa-a", to: "sa-recreated"},
		{name: "recreated Deployment", index: 2, from: "deployment-a", to: "deployment-recreated"},
		{name: "unobserved generation", index: 2, from: `"observedGeneration":4`, to: `"observedGeneration":3`},
		{name: "incorrect Deployment selector", index: 2, from: `"matchLabels":{"iori.example/component":"worker"}`, to: `"matchLabels":{"iori.example/component":"other"}`},
		{name: "old Deployment command", index: 2, from: routedCommand, to: routedOldCommand},
		{name: "unexpected Deployment template annotation", index: 2, from: `"plan-a"`, to: `"plan-other"`},
		{name: "wrong ReplicaSet owner", index: 4, from: "deployment-a", to: "deployment-other"},
		{name: "same ReplicaSet annotations on a different full template", index: 4, from: `"serve"`, to: `"different"`},
		{name: "old ReplicaSet still wants a replica", index: 3, from: `"spec":{"replicas":0`, to: `"spec":{"replicas":1`},
		{name: "ambiguous current template even at zero replicas", index: 3, from: `"plan-old"`, to: `"plan-a"`},
		{name: "ReplicaSet list changed pages", index: 4, from: "rs-list-a", to: "rs-list-unrelated"},
		{name: "Pod with wrong ReplicaSet UID", index: 5, from: "current-uid", to: "former-uid"},
		{name: "Ready Pod count differs from controller status", index: 5, from: `"status":"True"`, to: `"status":"False"`},
		{name: "current Pod terminating", index: 5, from: `"annotations":`, to: `"deletionTimestamp":"2026-12-05T00:00:00Z","annotations":`},
		{name: "former Pod still running", index: 6, from: `"phase":"Succeeded"`, to: `"phase":"Running"`},
		{name: "Pod has wrong template hash", index: 5, from: "current-hash", to: "other-hash"},
		{name: "Pod changed expected annotation", index: 5, from: `"plan-a"`, to: `"plan-old"`},
		{name: "Pod changed expected regular container image", index: 5, from: "app:stable", to: "app:other"},
		{name: "Pod changed launcher arguments", index: 5, from: `"serve"`, to: `"other"`},
		{name: "only init container has app status", index: 5, from: `"containerStatuses":`, to: `"initContainerStatuses":`},
		{name: "Pod version changed between reads", index: 7, from: "rv-pod-a", to: "rv-pod-after"},
		{name: "ReplicaSet version changed between reads", index: 8, from: "current-version", to: "current-version-after"},
		{name: "Deployment version changed between reads", index: 9, from: "deployment-version", to: "deployment-version-after"},
		{name: "namespace lifetime changed between reads", index: 11, from: "namespace-a", to: "namespace-after"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responses := routedDeploymentFixture()
			body := responses[tc.index].body
			responses[tc.index].body = strings.Replace(body, tc.from, tc.to, 1)
			if body == responses[tc.index].body {
				t.Fatal("fixture did not change")
			}
			reader, _ := routedDeploymentTestReader(t, responses)
			got, err := reader.Observe(t.Context(), routedDeploymentTestQuery())
			if !errors.Is(err, ErrUnavailable) || !reflect.DeepEqual(got, RoutedDeploymentObservation{}) {
				t.Fatalf("observation = %+v, error = %v", got, err)
			}
		})
	}
}

type routedDeploymentResponse struct {
	path, body, next string
}

func routedDeploymentFixture() []routedDeploymentResponse {
	return routedDeploymentFixtureForPods(2, routedPod("pod-a"), routedPod("pod-b"))
}

func routedDeploymentFixtureForPods(ready int, pods ...string) []routedDeploymentResponse {
	deployment := fmt.Sprintf(`{"kind":"Deployment","apiVersion":"apps/v1","metadata":{"name":"workload-a",
		"namespace":"account-a","uid":"deployment-a","resourceVersion":"deployment-version","generation":4,
		"labels":{"iori.example/component":"worker"},"annotations":{"%s":%q}},
		"spec":{"replicas":%d,"selector":{"matchLabels":{"iori.example/component":"worker"}},"template":%s},
		"status":{"observedGeneration":4,"replicas":%d,"updatedReplicas":%d,"readyReplicas":%d,"availableReplicas":%d}}`,
		WorkloadCommandAnnotation, routedCommand, len(pods), routedTemplate("", "plan-a"), len(pods), len(pods), ready, ready)
	current := routedReplicaSetFixture("current", "plan-a", len(pods), ready)
	former := routedReplicaSetFixture("former", "plan-old", 0, 0)
	terminal := `{"metadata":{"name":"pod-old","namespace":"account-a","uid":"old-pod-uid","resourceVersion":"old-pod-version",
		"labels":{"iori.example/component":"worker","pod-template-hash":"former-hash"}},
		"spec":{},"status":{"phase":"Succeeded"}}`
	remainder := append(slices.Clone(pods[:len(pods)-1]), terminal)
	full := append([]string{terminal}, pods...)
	return []routedDeploymentResponse{
		{path: provenanceNamespacePath, body: provenanceNamespace},
		{path: provenanceAccountPath, body: provenanceAccount},
		{path: provenanceDeploymentPath, body: deployment},
		{path: routedReplicaSetsPath, body: retirementReplicaSetListBody("rs-list-a", "rs+next", former)},
		{path: routedReplicaSetsPath, body: retirementReplicaSetListBody("rs-list-a", "", current), next: "rs+next"},
		{path: routedPodsPath, body: listBody("pods-list-a", "pods/next", pods[len(pods)-1])},
		{path: routedPodsPath, body: listBody("pods-list-a", "", remainder...), next: "pods/next"},
		{path: routedPodsPath, body: listBody("pods-list-b", "", full...)},
		{path: routedReplicaSetsPath, body: retirementReplicaSetListBody("rs-list-b", "", current, former)},
		{path: provenanceDeploymentPath, body: deployment},
		{path: provenanceAccountPath, body: provenanceAccount},
		{path: provenanceNamespacePath, body: provenanceNamespace},
	}
}

func routedTemplate(hash, annotation string) string {
	labels := `"iori.example/component":"worker"`
	if hash != "" {
		labels += fmt.Sprintf(`,"pod-template-hash":%q`, hash)
	}
	return fmt.Sprintf(`{"metadata":{"labels":{%s},"annotations":{"%s":%q}},
		"spec":{"serviceAccountName":"app-a","containers":[%s]}}`, labels, routedAnnotation, annotation, routedMain)
}

func routedReplicaSetFixture(name, annotation string, replicas, ready int) string {
	hash := name + "-hash"
	return fmt.Sprintf(`{"metadata":{"name":%q,"namespace":"account-a","uid":%q,"resourceVersion":%q,"generation":2,
		"labels":{"iori.example/component":"worker","pod-template-hash":%q},
		"ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"workload-a","uid":"deployment-a","controller":true}]},
		"spec":{"replicas":%d,"selector":{"matchLabels":{"iori.example/component":"worker","pod-template-hash":%q}},"template":%s},
		"status":{"observedGeneration":2,"replicas":%d,"readyReplicas":%d,"fullyLabeledReplicas":%d}}`,
		name, name+"-uid", name+"-version", hash, replicas, hash, routedTemplate(hash, annotation), replicas, ready, replicas)
}

func routedPod(name string) string {
	status := fmt.Sprintf(`{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],
		"containerStatuses":[{"name":"app","image":"example.com/app:stable","containerID":%q,"ready":true,"restartCount":0,
			"state":{"running":{"startedAt":"2026-12-05T00:00:00Z"}}}]}`, "containerd://"+name)
	return routedPodWithStatus(name, status)
}

func routedNotReadyPod(name string, phase PodPhase) string {
	return routedPodWithStatus(name, fmt.Sprintf(`{"phase":%q,"conditions":[{"type":"Ready","status":"False"}]}`, phase))
}

func routedPodWithStatus(name, status string) string {
	return fmt.Sprintf(`{"metadata":{"name":%q,"namespace":"account-a","uid":%q,"resourceVersion":%q,
		"labels":{"iori.example/component":"worker","pod-template-hash":"current-hash"},"annotations":{"%s":"plan-a","injected":"true"},
		"ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"current","uid":"current-uid","controller":true}]},
		"spec":{"nodeName":"node-a","serviceAccountName":"app-a","containers":[%s]},
		"status":%s}`, name, "uid-"+name, "rv-"+name, routedAnnotation, routedMain, status)
}

func routedDeploymentTestQuery() RoutedDeploymentQuery {
	return RoutedDeploymentQuery{
		CommandMarker: routedCommand, Annotations: map[string]string{routedAnnotation: "plan-a"}, Replicas: 2,
	}
}

func routedDeploymentTestReader(t *testing.T, replies []routedDeploymentResponse) (*RoutedDeploymentReader, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	_, cfg := testReader(t, func(w http.ResponseWriter, r *http.Request) {
		index := int(requests.Add(1)) - 1
		if index >= len(replies) {
			t.Errorf("unexpected request %s", r.URL.RequestURI())
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply := replies[index]
		query := r.URL.Query()
		if r.Method != http.MethodGet || r.URL.Path != reply.path ||
			r.Header.Get("Authorization") != "Bearer test-reader" || query.Has("resourceVersion") || query.Has("resourceVersionMatch") ||
			query.Get("continue") != reply.next || query.Has("continue") != (reply.next != "") {
			t.Errorf("unexpected request %s %s, want %s with continue %q", r.Method, r.URL.RequestURI(), reply.path, reply.next)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if reply.path == routedPodsPath || reply.path == routedReplicaSetsPath {
			if query.Get("labelSelector") != selectKey+"="+selectValue || query.Get("limit") != "64" {
				t.Errorf("unscoped LIST %s", r.URL.RequestURI())
			}
		}
		writeJSON(w, reply.body)
	}, nil)
	pin := deploymentProvenancePin()
	reader, err := NewRoutedDeploymentReader(RoutedDeploymentConfig{
		PodProvenanceConfig: PodProvenanceConfig{Config: cfg, NamespaceUID: "namespace-a", Deployment: &pin},
		ClusterID:           "cluster-a", ContainerName: "app",
	})
	if err != nil {
		t.Fatal(err)
	}
	return reader, &requests
}
