// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
)

func TestFixedDeploymentReadersUseInfrastructureQueue(t *testing.T) {
	const token = "fixed-deployment-fixture-token"
	cfg := fixedDeploymentFixtureConfig()
	bindings, err := cfg.fixedDeploymentBindings()
	if err != nil || len(bindings) != 3 {
		t.Fatalf("fixed slots: %d, %v", len(bindings), err)
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	request := deploymentReadbackRequest{
		Version: 1, Generation: 2, Revision: 3, Replicas: 1, CommandMarker: "cmd-" + strings.Repeat("c", 64),
		LaunchPlanDigest: digest, ProfileDigest: "sha256:" + strings.Repeat("b", 64), ManifestReference: "registry.test/app@" + digest,
	}
	responses := make(map[string]json.RawMessage)
	pins := make(map[[32]byte]bool)
	byTarget := make(map[string]fixedDeploymentBinding)
	for _, binding := range bindings {
		if binding.pin == ([32]byte{}) || pins[binding.pin] {
			t.Fatalf("Deployment %q requires a distinct pin", binding.object.Name)
		}
		pins[binding.pin] = true
		byTarget[binding.cfg.WorkloadTargetID] = binding
		maps.Copy(responses, fixedDeploymentFixtureReplies(t, binding.cfg.Slot, request, binding.cfg.RouteID != ""))
	}
	type replacement struct {
		key      string
		body     []byte
		observed atomic.Bool
	}
	var changed atomic.Pointer[replacement]
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+token {
			t.Errorf("unexpected Kubernetes request %s %s", r.Method, r.URL)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		body := responses[r.URL.RequestURI()]
		if body == nil {
			t.Errorf("unexpected Kubernetes path or selector: %s", r.URL)
			http.NotFound(w, r)
			return
		}
		if edit := changed.Load(); edit != nil && edit.key == r.URL.RequestURI() {
			edit.observed.Store(true)
			body = edit.body
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(kube.Close)
	dir := protectedFixtureDir(t)
	caFile := writeFile(t, dir, "kube.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw}), 0400)
	tokenFile := writeFile(t, dir, "token", []byte(token), 0400)
	readers, release, err := cfg.openFixedDeployments(kube.URL, caFile, tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	controller := &infrastructureReconciler{deployments: readers}
	tasks := startInfrastructureAPI(t, controller.reconcile)
	for _, binding := range bindings {
		isOrdinary := binding.cfg.WorkloadCommandOwner != nil
		t.Run(binding.cfg.WorkloadTargetID, func(t *testing.T) {
			input := request
			input.Scope, input.Ordinary = binding.scope, isOrdinary
			got, err := binding.client(tasks).Observe(t.Context(), input)
			slot := binding.cfg.Slot
			if err != nil || got.Scope != binding.scope || got.Ordinary != isOrdinary ||
				got.NamespaceUID != kubeobserve.UID(slot.NamespaceUID) || got.DeploymentUID != kubeobserve.UID(slot.DeploymentUID) ||
				got.ServiceAccountUID != kubeobserve.UID(slot.ServiceAccountUID) || got.ReplicaSetUID != kubeobserve.UID(slot.DeploymentUID+"-rs") ||
				got.DeploymentResourceVersion != "31" || got.ReplicaSetResourceVersion != "32" || len(got.Pods) != 1 ||
				got.Pods[0] != (deploymentReadbackPod{UID: kubeobserve.UID(slot.DeploymentUID + "-pod"), ResourceVersion: "33", Ready: !isOrdinary}) {
				t.Fatalf("fixed deployment observation: %+v, error: %v", got, err)
			}
		})
	}

	ordinary := byTarget["ordinary-target"].cfg
	routedBinding := byTarget["routed-target"]
	routed := routedBinding.cfg
	secondary := byTarget["routed-secondary-target"].cfg
	core := "/api/v1/namespaces/" + routed.Slot.AccountID
	deployment := "/apis/apps/v1/namespaces/" + routed.Slot.AccountID + "/deployments/" + routed.Slot.DeploymentName
	for _, tc := range []struct {
		name, key, original, injected string
	}{
		{name: "foreign Namespace UID", key: core, original: routed.Slot.NamespaceUID, injected: "00000000-0000-4000-8000-000000000007"},
		{name: "foreign ServiceAccount UID", key: core + "/serviceaccounts/" + routed.Slot.ApplicationID,
			original: routed.Slot.ServiceAccountUID, injected: ordinary.Slot.ServiceAccountUID},
		{name: "other Deployment name on the same route", key: deployment, original: routed.Slot.DeploymentName, injected: secondary.Slot.DeploymentName},
		{name: "other Deployment UID on the same route", key: deployment, original: routed.Slot.DeploymentUID, injected: secondary.Slot.DeploymentUID},
		{name: "other Deployment selector on the same route", key: deployment,
			original: `"selector":{"matchLabels":{"app":"routed"}}`, injected: `"selector":{"matchLabels":{"app":"routed-secondary"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := responses[tc.key]
			if !bytes.Contains(body, []byte(tc.original)) {
				t.Fatalf("fixture has no %q at %s", tc.original, tc.key)
			}
			edit := &replacement{key: tc.key, body: bytes.Replace(body, []byte(tc.original), []byte(tc.injected), 1)}
			changed.Store(edit)
			t.Cleanup(func() { changed.Store(nil) })
			input := request
			input.Scope = routedBinding.scope
			got, err := routedBinding.client(tasks).Observe(t.Context(), input)
			if err == nil || !edit.observed.Load() || got.Version != 0 || len(got.Pods) != 0 {
				t.Fatalf("replacement reached Kubernetes: %v, observation: %+v, error: %v", edit.observed.Load(), got, err)
			}
		})
	}
}

func fixedDeploymentFixtureConfig() Config {
	const evidenceTarget = "status-target"
	ordinary := kubernetesStatusReadbackConfig{
		EvidenceTargetID: evidenceTarget, WorkloadTargetID: "ordinary-target", WorkloadOwnerID: "workload-owner",
		Timeout: Duration(3 * time.Second),
		Slot: effectSlot{
			AccountID: "acc00000000000000001", ProjectID: "prj00000000000000001", ApplicationID: "iap-00000000000000001",
			EnvironmentID: "ien-00000000000000001", ComponentID: "worker", ClusterID: kindDeliveryCluster,
			NamespaceUID: "00000000-0000-4000-8000-000000000001", ServiceAccountUID: "00000000-0000-4000-8000-000000000002",
			DeploymentUID: "00000000-0000-4000-8000-000000000003", DeploymentName: "ien-00000000000000001",
			SelectorLabels: map[string]string{"app": "ordinary"},
		},
		WorkloadCommandOwner: &ReadOwner{Origin: "https://workload-owner.test", PeerURI: "spiffe://test/owners/workload"},
	}
	routed := ordinary
	routed.WorkloadTargetID = "routed-target"
	routed.RouteTargetID, routed.RouteID, routed.RouteVersion = "route-target", "route", "v1"
	routed.Slot.ApplicationID, routed.Slot.EnvironmentID = "iap-00000000000000002", "ien-00000000000000002"
	routed.Slot.DeploymentName = routed.Slot.EnvironmentID
	routed.Slot.ServiceAccountUID = "00000000-0000-4000-8000-000000000004"
	routed.Slot.DeploymentUID = "00000000-0000-4000-8000-000000000005"
	routed.Slot.SelectorLabels = map[string]string{"app": "routed"}
	routed.WorkloadCommandOwner = nil
	routed.RouteOwner = ReadOwner{Origin: "https://route-owner.test", PeerURI: "spiffe://test/owners/route"}
	secondary := routed
	secondary.WorkloadTargetID = "routed-secondary-target"
	secondary.Slot.DeploymentName = routed.Slot.DeploymentName + "-secondary"
	secondary.Slot.DeploymentUID = "00000000-0000-4000-8000-000000000006"
	secondary.Slot.SelectorLabels = map[string]string{"app": "routed-secondary"}
	return Config{InstallationID: "iori-mvp", Platform: PlatformConfig{Evidence: EvidenceConfig{
		Targets: []EvidenceTarget{
			{Kind: "workloads", TargetID: evidenceTarget, OwnerID: "status-owner"},
			{Kind: "workloads", TargetID: ordinary.WorkloadTargetID, OwnerID: ordinary.WorkloadOwnerID},
			{Kind: "workloads", TargetID: routed.WorkloadTargetID, OwnerID: routed.WorkloadOwnerID},
			{Kind: "workloads", TargetID: secondary.WorkloadTargetID, OwnerID: secondary.WorkloadOwnerID},
			{Kind: "routes", TargetID: routed.RouteTargetID, OwnerID: "route-owner"},
		},
		KubernetesReadback: []kubernetesStatusReadbackConfig{ordinary, routed, secondary},
	}}}
}

func fixedDeploymentFixtureReplies(t *testing.T, slot effectSlot, request deploymentReadbackRequest, ready bool) map[string]json.RawMessage {
	t.Helper()
	const hash = "abc123"
	metadata := func(name, uid, resourceVersion string) map[string]any {
		return map[string]any{"name": name, "namespace": slot.AccountID, "uid": uid, "resourceVersion": resourceVersion}
	}
	object := func(version, kind string, metadata map[string]any) map[string]any {
		return map[string]any{"apiVersion": version, "kind": kind, "metadata": metadata}
	}
	owner := func(kind, name, uid string) []map[string]any {
		return []map[string]any{{"apiVersion": "apps/v1", "kind": kind, "name": name, "uid": uid, "controller": true}}
	}
	annotations := map[string]string{
		launchadmission.GenerationAnnotation: strconv.FormatInt(request.Generation, 10), launchadmission.RevisionAnnotation: strconv.FormatInt(request.Revision, 10),
		launchadmission.LaunchPlanAnnotation: request.LaunchPlanDigest, launchadmission.ProfileDigestAnnotation: request.ProfileDigest,
	}
	podSpec := map[string]any{"serviceAccountName": slot.ApplicationID,
		"containers": []map[string]string{{"name": "app", "image": request.ManifestReference}}}
	podTemplate := func(labels map[string]string) map[string]any {
		return map[string]any{"metadata": map[string]any{"labels": labels, "annotations": annotations}, "spec": podSpec}
	}
	controllerSpec := func(labels map[string]string) map[string]any {
		return map[string]any{"replicas": request.Replicas, "selector": map[string]any{"matchLabels": labels}, "template": podTemplate(labels)}
	}
	status := map[string]any{"observedGeneration": 1, "replicas": request.Replicas, "updatedReplicas": request.Replicas, "readyReplicas": 0}
	condition := "False"
	if ready {
		status["readyReplicas"] = request.Replicas
		condition = "True"
	}
	deploymentMeta := metadata(slot.DeploymentName, slot.DeploymentUID, "31")
	deploymentMeta["generation"], deploymentMeta["labels"] = 1, slot.SelectorLabels
	deploymentMeta["annotations"] = map[string]string{kubeobserve.WorkloadCommandAnnotation: request.CommandMarker}
	deployment := object("apps/v1", "Deployment", deploymentMeta)
	deployment["spec"], deployment["status"] = controllerSpec(slot.SelectorLabels), status

	labels := maps.Clone(slot.SelectorLabels)
	labels["pod-template-hash"] = hash
	rsName, rsUID := slot.DeploymentName+"-"+hash, slot.DeploymentUID+"-rs"
	rsMeta := metadata(rsName, rsUID, "32")
	rsMeta["generation"], rsMeta["labels"] = 1, labels
	rsMeta["ownerReferences"] = owner("Deployment", slot.DeploymentName, slot.DeploymentUID)
	replicaSet := object("apps/v1", "ReplicaSet", rsMeta)
	replicaSet["spec"], replicaSet["status"] = controllerSpec(labels), status

	podMeta := metadata(rsName+"-pod", slot.DeploymentUID+"-pod", "33")
	podMeta["labels"], podMeta["annotations"], podMeta["ownerReferences"] = labels, annotations, owner("ReplicaSet", rsName, rsUID)
	pod := object("v1", "Pod", podMeta)
	boundPod := maps.Clone(podSpec)
	boundPod["nodeName"] = "fixture-node"
	pod["spec"] = boundPod
	pod["status"] = map[string]any{
		"phase": "Running", "conditions": []map[string]string{{"type": "Ready", "status": condition}},
		"containerStatuses": []map[string]any{{"name": "app", "image": request.ManifestReference, "imageID": request.ManifestReference,
			"containerID": "containerd://fixture", "ready": ready, "restartCount": 0,
			"state": map[string]any{"running": map[string]string{"startedAt": "2026-01-01T00:00:00Z"}}}},
	}
	list := func(version, kind string, item map[string]any) json.RawMessage {
		body := object(version, kind, map[string]any{"resourceVersion": "34"})
		body["items"] = []map[string]any{item}
		return cohortFixtureJSON(t, body)
	}
	core, apps := "/api/v1/namespaces/"+slot.AccountID, "/apis/apps/v1/namespaces/"+slot.AccountID
	query := "?" + url.Values{"labelSelector": {"app=" + slot.SelectorLabels["app"]}, "limit": {"64"}}.Encode()
	return map[string]json.RawMessage{
		core: cohortFixtureJSON(t, object("v1", "Namespace", map[string]any{
			"name": slot.AccountID, "uid": slot.NamespaceUID, "resourceVersion": "16"})),
		core + "/serviceaccounts/" + slot.ApplicationID: cohortFixtureJSON(t, object("v1", "ServiceAccount", metadata(slot.ApplicationID, slot.ServiceAccountUID, "24"))),
		apps + "/deployments/" + slot.DeploymentName:    cohortFixtureJSON(t, deployment),
		apps + "/replicasets" + query:                   list("apps/v1", "ReplicaSetList", replicaSet),
		core + "/pods" + query:                          list("v1", "PodList", pod),
	}
}
