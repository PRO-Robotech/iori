// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/podshape"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestWorkloadCollectionRealApprovedDeployment(t *testing.T) {
	const (
		accountUID = "63fe95fd-beba-4082-94ce-1089e2398735"
		rsUID      = "8bc6a537-2cf9-4336-8b2c-b3f535fa10cd"
		podUID     = "35fc0342-f568-46e7-81fc-b32fa33e59a1"
		nodeUID    = "node-a"
		appID      = "containerd://app-attempt"
		initID     = "containerd://init-attempt"
		envLabel   = "iori.pro-robotech.io/environment-id"
		hashLabel  = "pod-template-hash"
		hash       = "6748cdd5cc"
	)
	q := workloadFactFixture()
	q.Deployment.Address.ProjectID = "prj0123456789abcdefg"
	q.Deployment.NamespaceUID = "7ce87369-99f9-454c-bcbc-21370c6b5adc"
	q.Deployment.DeploymentUID = "39bc295c-d330-4119-9254-d876c71c93ff"
	key, object := q.objects()
	address := key.Address
	labels := map[string]string{envLabel: object.Name}
	replicaLabels := map[string]string{envLabel: object.Name, hashLabel: hash}
	digest := func(char string) string { return "sha256:" + strings.Repeat(char, 64) }
	image := func(repository, manifest, config string) registry.LaunchImage {
		return registry.LaunchImage{Reference: repository + "@" + manifest, Platform: "linux/amd64",
			ManifestDigest: manifest, ConfigDigest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(config))), Config: []byte(config)}
	}
	application := image("registry.test/iori/apps/"+address.AccountID+"--"+address.ApplicationID, digest("a"),
		`{"config":{"Entrypoint":["/worker"]}}`)
	carrier := image("registry.test/platform/launcher", digest("b"), `{"config":{"Entrypoint":["/iori-launch"]}}`)
	renderer, err := deploymentrender.New(deploymentrender.Config{Key: key, Object: object, ComponentID: "worker",
		ServiceAccountUID: accountUID, CarrierImage: carrier.Reference, RuntimeClassName: "restricted",
		ReadOnlyRootFilesystem: true, Labels: labels, RunAsUser: 10001, RunAsGroup: 10002,
		ImageSource: cohortFixtureImages{application.Reference: application, carrier.Reference: carrier}})
	if err != nil {
		t.Fatal(err)
	}
	protected := store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}
	_, protectedDigest, ok := store.CanonicalFenceTargets([]store.FenceTarget{protected})
	if !ok {
		t.Fatal("invalid workload fixture inventory")
	}
	declared := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
		ComponentId: "worker", Kind: "worker", Image: application.Reference, Replicas: proto.Int32(1),
	}}}
	normalized, err := spec.NormalizeV1(declared, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	target := &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: 7, Revision: proto.Int64(11),
			Address: &ioriv1.EnvironmentAddress{AccountId: address.AccountID, ProjectId: address.ProjectID,
				ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID}},
		PlanState: "usable", ProtectedTargetsDigest: protectedDigest,
		ProtectedTargets: []*ioriv1.FenceTarget{{Kind: protected.Kind, TargetId: protected.TargetID}},
		Current: &ioriv1.SpecSnapshot{Revision: 11, Spec: declared, NormalizationVersion: spec.Version3,
			SpecDigest: normalized.Digest},
	}
	input := deploymentrender.NativeLaunchInputs{Bindings: []statusevidence.Binding{}, Render: []effectreadback.WorkloadRenderBinding{},
		SubjectTokenAudience: "urn:kaname:iori:workload", FederationTokenAudience: "https://kaname.test/federation",
		VaultAudience: "urn:iori:vault:profile-11"}
	scope, launchDigest, err := renderer.DeriveNativeLaunchPlan(t.Context(), key, target, input)
	if err != nil {
		t.Fatal(err)
	}
	plan := &effectreadback.WorkloadPlan{Scope: scope, Target: protected, ComponentID: "worker",
		ClusterID: object.ClusterID, NamespaceUID: object.NamespaceUID, ServiceAccountUID: accountUID,
		ProfileID: "profile-11", ProfileDigest: digest("c"), LaunchPlanDigest: launchDigest,
		Bindings: input.Bindings, Render: input.Render, VaultAudience: input.VaultAudience,
		DirectDelivery: &effectreadback.DirectDeliveryPlan{ConfigMap: "worker.11", MaterialDigest: digest("d"),
			SubjectTokenAudience: input.SubjectTokenAudience, FederationTokenAudience: input.FederationTokenAudience}}
	change, launch, err := renderer.RenderBaselineLaunch(t.Context(), key, target, plan)
	if err != nil {
		t.Fatal(err)
	}
	query := kubeobserve.RoutedDeploymentQuery{CommandMarker: "cmd-" + strings.Repeat("e", 64),
		ManifestReference: application.Reference, Replicas: change.Replicas, Annotations: map[string]string{
			deploymentrender.GenerationAnnotation:    strconv.FormatInt(scope.AssignmentGeneration, 10),
			deploymentrender.RevisionAnnotation:      strconv.FormatInt(scope.SpecRevision, 10),
			deploymentrender.ProfileAnnotation:       plan.ProfileID,
			deploymentrender.LaunchPlanAnnotation:    plan.LaunchPlanDigest,
			deploymentrender.ProfileDigestAnnotation: plan.ProfileDigest,
		}, Ordinary: &kubeobserve.OrdinaryDeploymentProof{RenderedTemplate: change.Template, VerifyPod: launch.VerifyPod,
			VerifyImageConfig: renderer.ConfigVerifier(t.Context(), launch), AllowUnprobedWorker: true}}

	objectJSON := func(version, kind string, metadata map[string]any) map[string]any {
		return map[string]any{"apiVersion": version, "kind": kind, "metadata": metadata}
	}
	list := func(version, kind, resourceVersion string, item map[string]any) json.RawMessage {
		body := objectJSON(version, kind, map[string]any{"resourceVersion": resourceVersion})
		body["items"] = []any{item}
		return cohortFixtureJSON(t, body)
	}
	owner := func(kind, name, uid string) []any {
		return []any{map[string]any{"apiVersion": "apps/v1", "kind": kind, "name": name, "uid": uid, "controller": true}}
	}
	replicaSpec := func(selector map[string]string, template any) map[string]any {
		return map[string]any{"replicas": 1, "selector": map[string]any{"matchLabels": selector}, "template": template}
	}
	status := map[string]any{"observedGeneration": 1, "replicas": 1, "updatedReplicas": 1, "readyReplicas": 1,
		"availableReplicas": 1, "fullyLabeledReplicas": 1}
	deployment := objectJSON("apps/v1", "Deployment", map[string]any{"name": object.Name, "namespace": object.Namespace,
		"uid": object.UID, "resourceVersion": "31", "generation": 1, "labels": labels,
		"annotations": map[string]string{kubeobserve.WorkloadCommandAnnotation: query.CommandMarker}})
	deployment["spec"], deployment["status"] = replicaSpec(labels, change.Template), status
	rsName := object.Name + "-" + hash
	var replicaTemplate map[string]any
	if err := json.Unmarshal(change.Template, &replicaTemplate); err != nil {
		t.Fatal(err)
	}
	replicaTemplate["metadata"].(map[string]any)["labels"] = replicaLabels
	replicaSet := objectJSON("apps/v1", "ReplicaSet", map[string]any{"name": rsName, "namespace": object.Namespace,
		"uid": rsUID, "resourceVersion": "32", "generation": 1, "labels": replicaLabels,
		"ownerReferences": owner("Deployment", object.Name, object.UID)})
	replicaSet["spec"], replicaSet["status"] = replicaSpec(replicaLabels, replicaTemplate), status

	var pod map[string]any
	if err := json.Unmarshal(change.Template, &pod); err != nil {
		t.Fatal(err)
	}
	pod["apiVersion"], pod["kind"] = "v1", "Pod"
	podMetadata := pod["metadata"].(map[string]any)
	podMetadata["name"], podMetadata["namespace"], podMetadata["uid"] = rsName+"-abcd", object.Namespace, podUID
	podMetadata["labels"], podMetadata["ownerReferences"] = replicaLabels, owner("ReplicaSet", rsName, rsUID)
	admitCohortFixturePod(t, launch, carrier.Reference, pod)
	podMetadata["resourceVersion"] = "90"
	podSpec := pod["spec"].(map[string]any)
	podSpec["nodeName"] = q.Scope.Node
	const (
		initStarted  = "2026-12-04T23:59:55Z"
		initFinished = "2026-12-04T23:59:59Z"
		appStarted   = "2026-12-05T00:00:00Z"
	)
	initName := podSpec["initContainers"].([]any)[0].(map[string]any)["name"]
	initStatus := map[string]any{"name": initName, "image": carrier.ConfigDigest, "imageID": carrier.Reference,
		"containerID": initID, "ready": true, "restartCount": 0, "state": map[string]any{"terminated": map[string]any{
			"exitCode": 0, "containerID": initID, "startedAt": initStarted, "finishedAt": initFinished,
		}}}
	pod["status"] = map[string]any{"phase": "Running", "conditions": []any{map[string]string{"type": "Ready", "status": "True"}},
		"initContainerStatuses": []any{initStatus}, "containerStatuses": []any{map[string]any{
			"name": "app", "image": application.ConfigDigest, "imageID": application.Reference, "containerID": appID,
			"ready": true, "restartCount": 0, "state": map[string]any{"running": map[string]string{"startedAt": appStarted}},
		}}}
	if err := launch.VerifyPod(cohortFixtureJSON(t, pod)); err != nil {
		t.Fatalf("admitted Pod fixture failed local approval: %v", err)
	}
	rawPod := cohortFixtureJSON(t, pod)
	shape, err := podshape.Persisted(rawPod)
	if err != nil {
		t.Fatal(err)
	}
	podLists := []json.RawMessage{list("v1", "PodList", "91", pod)}
	podSpec["runtimeClassName"] = "other-restricted"
	podLists = append(podLists, list("v1", "PodList", "91", pod))
	podSpec["runtimeClassName"] = "restricted"
	initStatus["image"] = digest("f")
	podLists = append(podLists, list("v1", "PodList", "91", pod))

	namespace := objectJSON("v1", "Namespace", map[string]any{"name": object.Namespace, "uid": object.NamespaceUID, "resourceVersion": "16"})
	namespace["status"] = map[string]string{"phase": "Active"}
	core := "/api/v1/namespaces/" + object.Namespace
	apps := "/apis/apps/v1/namespaces/" + object.Namespace
	responses := map[string]json.RawMessage{
		core:                               cohortFixtureJSON(t, namespace),
		core + "/pods/" + rsName + "-abcd": rawPod,
		apps + "/replicasets/" + rsName:    cohortFixtureJSON(t, replicaSet),
		core + "/serviceaccounts/" + address.ApplicationID: cohortFixtureJSON(t, objectJSON("v1", "ServiceAccount",
			map[string]any{"name": address.ApplicationID, "namespace": object.Namespace, "uid": accountUID, "resourceVersion": "24"})),
		apps + "/deployments/" + object.Name: cohortFixtureJSON(t, deployment),
		apps + "/replicasets":                list("apps/v1", "ReplicaSetList", "33", replicaSet),
		"/api/v1/nodes/" + q.Scope.Node: cohortFixtureJSON(t, objectJSON("v1", "Node",
			map[string]any{"name": q.Scope.Node, "uid": nodeUID, "resourceVersion": "34"})),
	}
	t.Run("scoped Guard central Pod evidence", func(t *testing.T) {
		checkScopedPodEvidence(t, q, accountUID, rsName+"-abcd", podUID, rsUID, shape, launch, responses, podLists[0])
	})
	var mode, podReads atomic.Int32
	client := startWorkloadFactFixture(t, q, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Errorf("unexpected Kubernetes request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		reply := responses[r.URL.Path]
		if r.URL.Path == core+"/pods" || r.URL.Path == apps+"/replicasets" {
			if params := r.URL.Query(); params.Get("labelSelector") != envLabel+"="+object.Name ||
				params.Get("limit") != "64" || len(params) != 2 {
				t.Errorf("unexpected observation selector: %s", r.URL)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if r.URL.Path == core+"/pods" {
				podReads.Add(1)
				reply = podLists[mode.Load()]
			}
		}
		if reply == nil {
			t.Errorf("unexpected Kubernetes path %s", r.URL)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(reply)
	}))
	t.Run("persisted Pod for admitted CREATE", func(t *testing.T) {
		read := &nativeDeploymentRead{key: key, nativeWorkloadObservation: &nativeWorkloadObservation{workloadFacts: client}}
		w := &read.witness
		w.NamespaceUID, w.ServiceAccountUID, w.DeploymentUID = object.NamespaceUID, accountUID, object.UID
		w.Candidate.PodName, w.Candidate.PodUID, w.Candidate.ShapeDigest = rsName+"-abcd", podUID, shape
		w.Candidate.Query.ReplicaSetName, w.Candidate.Query.ReplicaSetUID = rsName, rsUID
		proof := kubeobserve.PodProvenanceQuery{Name: w.Candidate.PodName, UID: podUID,
			ServiceAccountName: address.ApplicationID, ServiceAccountUID: accountUID, FinalCreateDigest: shape,
			Owner: kubeobserve.OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: rsName, UID: rsUID, Controller: true}}
		if ok, err := read.confirmPod(t.Context(), proof, launch); err != nil || !ok {
			t.Fatalf("admitted Pod: %v, %v", ok, err)
		}
		// A replay cannot supply an unauthenticated resource version, or
		// select a different parent with the authenticated Pod's name.
		unbound := proof
		unbound.ResourceVersion = "99"
		if ok, err := read.confirmPod(t.Context(), unbound, launch); !errors.Is(err, workloadfence.ErrDenied) || ok {
			t.Fatalf("unbound version: %v, %v", ok, err)
		}
		proof.Owner.UID = "b434dd94-76f8-40b7-b23d-ce7fd66811df"
		if ok, err := read.confirmPod(t.Context(), proof, launch); !errors.Is(err, workloadfence.ErrDenied) || ok {
			t.Fatalf("changed parent: %v, %v", ok, err)
		}
		w.Candidate.Query.ReplicaSetUID = string(proof.Owner.UID)
		if ok, err := read.confirmPod(t.Context(), proof, launch); err != nil || ok {
			t.Fatalf("replaced ReplicaSet: %v, %v", ok, err)
		}
	})
	source, err := client.bind(key, object, accountUID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := source.ObserveApproved(t.Context(), query, launch)
	if err != nil || !got.Matches(object, accountUID, 1) || got.DeploymentResourceVersion != "31" ||
		got.ReplicaSetUID != rsUID || got.ReplicaSetResourceVersion != "32" ||
		got.OpeningPodListVersion != "91" || got.ClosingPodListVersion != "91" || podReads.Load() != 2 ||
		got.Cohort[0].UID != podUID || got.Cohort[0].ResourceVersion != "90" || !got.Cohort[0].Ready ||
		got.Cohort[0].NodeUID != nodeUID || got.Cohort[0].ContainerID != appID {
		t.Fatalf("approved cohort: %+v, %v (%d Pod LISTs)", got, err, podReads.Load())
	}
	for _, tc := range []struct {
		name string
		mode int32
		want int32
	}{
		{name: "changed persisted runtime class", mode: 1, want: 1},
		{name: "unverified carrier config", mode: 2, want: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mode.Store(tc.mode)
			podReads.Store(0)
			got, err := source.ObserveApproved(t.Context(), query, launch)
			if !errors.Is(err, workloadfence.ErrUnavailable) || got.Cohort != nil || podReads.Load() != tc.want {
				t.Fatalf("changed cohort: %+v, %v (%d Pod LISTs)", got, err, podReads.Load())
			}
		})
	}
}

type cohortFixtureImages map[string]registry.LaunchImage

func (s cohortFixtureImages) ReadLaunchImage(_ context.Context, reference, platform string) (registry.LaunchImage, error) {
	if image, ok := s[reference]; ok && image.Platform == platform {
		return image, nil
	}
	return registry.LaunchImage{}, fmt.Errorf("unexpected fixture image %q for %s", reference, platform)
}

func cohortFixtureJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func admitCohortFixturePod(t *testing.T, launch *deploymentrender.ApprovedLaunch, carrier string, pod map[string]any) {
	t.Helper()
	approval, _ := launch.DirectDeploymentApproval()
	if approval == nil {
		t.Fatal("missing direct Deployment approval")
	}
	admitWorkloadFixturePod(t, *approval, carrier, pod)
}
