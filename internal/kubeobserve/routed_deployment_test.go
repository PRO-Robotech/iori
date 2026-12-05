// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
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
		got.DeploymentUID != "deployment-a" || got.DeploymentResourceVersion != "deployment-version" ||
		got.ReplicaSetUID != "current-uid" || got.ReplicaSetResourceVersion != "current-version" ||
		len(got.Pods) != 2 || int(requests.Load()) != len(responses) {
		t.Fatalf("observation = %+v, requests = %d, error = %v", got, requests.Load(), err)
	}
	if got.Pods[0].Name != "pod-a" || got.Pods[0].UID != "uid-pod-a" || got.Pods[0].ResourceVersion != "rv-pod-a" ||
		got.Pods[0].NodeName != "node-a" || got.Pods[0].Container.ContainerID != "containerd://pod-a" ||
		got.Pods[1].Name != "pod-b" || got.Pods[0].Pod.Namespace != "account-a" {
		t.Fatalf("ready Pods = %+v", got.Pods)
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
		{name: "non Ready Pod", index: 5, from: `"status":"True"`, to: `"status":"False"`},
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
	deployment := fmt.Sprintf(`{"kind":"Deployment","apiVersion":"apps/v1","metadata":{"name":"workload-a",
		"namespace":"account-a","uid":"deployment-a","resourceVersion":"deployment-version","generation":4,
		"labels":{"iori.example/component":"worker"},"annotations":{"%s":%q}},
		"spec":{"replicas":2,"selector":{"matchLabels":{"iori.example/component":"worker"}},"template":%s},
		"status":{"observedGeneration":4,"replicas":2,"updatedReplicas":2,"readyReplicas":2,"availableReplicas":2}}`,
		WorkloadCommandAnnotation, routedCommand, routedTemplate("", "plan-a"))
	current := routedReplicaSetFixture("current", "plan-a", 2)
	former := routedReplicaSetFixture("former", "plan-old", 0)
	a := routedPod("pod-a")
	b := routedPod("pod-b")
	terminal := `{"metadata":{"name":"pod-old","namespace":"account-a","uid":"old-pod-uid","resourceVersion":"old-pod-version",
		"labels":{"iori.example/component":"worker","pod-template-hash":"former-hash"}},
		"spec":{},"status":{"phase":"Succeeded"}}`
	return []routedDeploymentResponse{
		{path: provenanceNamespacePath, body: provenanceNamespace},
		{path: provenanceAccountPath, body: provenanceAccount},
		{path: provenanceDeploymentPath, body: deployment},
		{path: routedReplicaSetsPath, body: retirementReplicaSetListBody("rs-list-a", "rs+next", former)},
		{path: routedReplicaSetsPath, body: retirementReplicaSetListBody("rs-list-a", "", current), next: "rs+next"},
		{path: routedPodsPath, body: listBody("pods-list-a", "pods/next", b)},
		{path: routedPodsPath, body: listBody("pods-list-a", "", a, terminal), next: "pods/next"},
		{path: routedPodsPath, body: listBody("pods-list-b", "", terminal, a, b)},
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

func routedReplicaSetFixture(name, annotation string, replicas int) string {
	hash := name + "-hash"
	return fmt.Sprintf(`{"metadata":{"name":%q,"namespace":"account-a","uid":%q,"resourceVersion":%q,"generation":2,
		"labels":{"iori.example/component":"worker","pod-template-hash":%q},
		"ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"workload-a","uid":"deployment-a","controller":true}]},
		"spec":{"replicas":%d,"selector":{"matchLabels":{"iori.example/component":"worker","pod-template-hash":%q}},"template":%s},
		"status":{"observedGeneration":2,"replicas":%d,"readyReplicas":%d,"fullyLabeledReplicas":%d}}`,
		name, name+"-uid", name+"-version", hash, replicas, hash, routedTemplate(hash, annotation), replicas, replicas, replicas)
}

func routedPod(name string) string {
	return fmt.Sprintf(`{"metadata":{"name":%q,"namespace":"account-a","uid":%q,"resourceVersion":%q,
		"labels":{"iori.example/component":"worker","pod-template-hash":"current-hash"},"annotations":{"%s":"plan-a","injected":"true"},
		"ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"current","uid":"current-uid","controller":true}]},
		"spec":{"nodeName":"node-a","serviceAccountName":"app-a","containers":[%s]},
		"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],
		"containerStatuses":[{"name":"app","image":"example.com/app:stable","containerID":%q,"ready":true,"restartCount":0,
			"state":{"running":{"startedAt":"2026-12-05T00:00:00Z"}}}]}}`,
		name, "uid-"+name, "rv-"+name, routedAnnotation, routedMain, "containerd://"+name)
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
