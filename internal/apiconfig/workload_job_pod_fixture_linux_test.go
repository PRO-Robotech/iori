// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/podshape"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestWorkloadObservationConfirmsApprovedJobPod(t *testing.T) {
	const (
		namespaceUID      = "24079535-58fe-4059-9ccf-5575a14ae7b1"
		serviceAccountUID = "24079535-58fe-4059-9ccf-5575a14ae7b2"
		jobUID            = "24079535-58fe-4059-9ccf-5575a14ae7b3"
		podUID            = "24079535-58fe-4059-9ccf-5575a14ae7b4"
		otherJobUID       = "24079535-58fe-4059-9ccf-5575a14ae7b5"
	)
	facts := workloadFactFixture()
	facts.Scope.JobTarget = "native-jobs"
	address := facts.Deployment.Address
	launch, otherProfile := workloadJobFixtureLaunches(t, facts.Scope, address, namespaceUID, serviceAccountUID)
	direct := launch.DirectApproval()
	jobName := launch.Plan.Slot.Name
	// Kubernetes reserves five characters within the 63-character generated name.
	podName := jobName[:58] + "abcde"

	var pod map[string]any
	if err := json.Unmarshal(launch.Plan.PodTemplate, &pod); err != nil {
		t.Fatal(err)
	}
	pod["apiVersion"], pod["kind"] = "v1", "Pod"
	metadata := pod["metadata"].(map[string]any)
	metadata["name"], metadata["namespace"], metadata["uid"] = podName, address.AccountID, podUID
	metadata["generateName"] = jobName + "-"
	metadata["ownerReferences"] = []any{map[string]any{
		"apiVersion": "batch/v1", "kind": "Job", "name": jobName, "uid": jobUID, "controller": true, "blockOwnerDeletion": true,
	}}
	metadata["finalizers"] = []string{podshape.JobTrackingFinalizer}
	labels := metadata["labels"].(map[string]any)
	labels["job-name"], labels["batch.kubernetes.io/job-name"] = jobName, jobName
	labels["controller-uid"], labels["batch.kubernetes.io/controller-uid"] = jobUID, jobUID
	approval, err := launch.PodObservationApproval()
	if err != nil {
		t.Fatal(err)
	}
	admitWorkloadFixturePod(t, direct, approval.CarrierImage(), pod)
	shape, err := podshape.FinalCreate(cohortFixtureJSON(t, pod))
	if err != nil {
		t.Fatal(err)
	}
	metadata["resourceVersion"] = "40"
	pod["status"] = map[string]string{"phase": "Pending"}

	core := "/api/v1/namespaces/" + address.AccountID
	serviceAccountPath := core + "/serviceaccounts/" + address.ApplicationID
	podPath := core + "/pods/" + podName
	responses := map[string]json.RawMessage{
		core: cohortFixtureJSON(t, map[string]any{
			"apiVersion": "v1", "kind": "Namespace", "status": map[string]string{"phase": "Active"},
			"metadata": map[string]string{"name": address.AccountID, "uid": namespaceUID, "resourceVersion": "16"},
		}),
		serviceAccountPath: cohortFixtureJSON(t, map[string]any{
			"apiVersion": "v1", "kind": "ServiceAccount",
			"metadata": map[string]string{"name": address.ApplicationID, "namespace": address.AccountID, "uid": serviceAccountUID, "resourceVersion": "24"},
		}),
		podPath: cohortFixtureJSON(t, pod),
	}
	for _, tc := range []struct {
		name     string
		ownerUID string
		launch   *deploymentrender.ApprovedJobLaunch
		want     bool
	}{
		{name: "approved Pending pod", ownerUID: jobUID, launch: launch, want: true},
		{name: "different Job UID", ownerUID: otherJobUID, launch: launch},
		{name: "different delivery profile", ownerUID: jobUID, launch: otherProfile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantReads := []string{core, serviceAccountPath, podPath}
			if tc.want {
				wantReads = append(wantReads, serviceAccountPath, core)
			}
			var reads atomic.Int32
			client := startWorkloadFactFixture(t, facts, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				i := int(reads.Add(1)) - 1
				if i >= len(wantReads) || r.URL.Path != wantReads[i] || r.URL.RawQuery != "" ||
					r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fixture-token" {
					t.Errorf("unexpected Kubernetes read %d: %s %s", i+1, r.Method, r.URL)
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(responses[r.URL.Path])
			}))
			reader := &nativeJobRead{
				nativeWorkloadObservation: &nativeWorkloadObservation{workloadFacts: client},
				receipt: jobledger.NativeJobPodReceipt{
					Query: jobledger.NativeJobPodQuery{Namespace: address.AccountID, NamespaceUID: namespaceUID,
						ServiceAccount: address.ApplicationID, ServiceAccountUID: serviceAccountUID, PodName: podName, PodUID: podUID},
					Run: jobledger.ActiveRunQuery{Gate: jobledger.Gate{Scope: jobledger.Scope{TargetID: facts.Scope.JobTarget}},
						Key: jobledger.Key{Address: address}, Slot: launch.Plan.Slot, JobUID: tc.ownerUID},
					Admission: jobledger.PodAttemptCandidate{ShapeDigest: shape},
				},
			}
			query := kubeobserve.PodProvenanceQuery{Name: podName, UID: podUID, ServiceAccountName: address.ApplicationID,
				ServiceAccountUID: serviceAccountUID, FinalCreateDigest: shape,
				Owner: kubeobserve.OwnerReference{APIVersion: "batch/v1", Kind: "Job", Name: jobName, UID: kubeobserve.UID(tc.ownerUID), Controller: true},
			}
			got, err := reader.confirmPod(t.Context(), query, tc.launch)
			if err != nil || got != tc.want || int(reads.Load()) != len(wantReads) {
				t.Fatalf("confirmPod = %t, %v after %d Kubernetes reads, want %t after %d reads", got, err, reads.Load(), tc.want, len(wantReads))
			}
		})
	}
}

func workloadJobFixtureLaunches(t *testing.T, facts workloadFactScope, address store.Address, namespaceUID, serviceAccountUID string,
) (*deploymentrender.ApprovedJobLaunch, *deploymentrender.ApprovedJobLaunch) {
	t.Helper()
	const component, run, revision, generation = "worker", "run-v1", 11, 7
	digest := func(char string) string { return "sha256:" + strings.Repeat(char, 64) }
	config := []byte(`{"config":{"Entrypoint":["/worker"]}}`)
	image := registry.LaunchImage{Reference: "registry.test/iori/apps/" + address.AccountID + "--" + address.ApplicationID + "@" + digest("a"),
		Platform: "linux/amd64", ManifestDigest: digest("a"), Config: config, ConfigDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(config))}
	scope := jobledger.Scope{InstallationID: facts.Installation, OwnerID: facts.JobTarget, TargetID: facts.JobTarget, Address: address}
	protected := store.FenceTarget{Kind: "jobs", TargetID: scope.TargetID}
	inventory, inventoryDigest, ok := store.CanonicalFenceTargets([]store.FenceTarget{protected})
	if !ok {
		t.Fatal("invalid Job fixture inventory")
	}
	normalized, err := spec.NormalizeV1(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
		ComponentId: component, Kind: "job", Image: image.Reference, RunKey: proto.String(run),
	}}}, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	definition := normalized.ComponentFingerprints[component]
	query := controllertarget.JobPlanQuery{
		Gate: jobledger.Gate{Open: true, Scope: scope, ControllerID: facts.Controller,
			Pair: jobledger.Pair{Generation: generation, Revision: revision, TargetsDigest: inventoryDigest}},
		Key:              jobledger.Key{InstallationID: scope.InstallationID, Address: address, ComponentID: component, RunKey: run},
		DefinitionDigest: definition, ProtectedTargets: inventory,
		Current: &ioriv1.SpecSnapshot{Revision: revision, Spec: normalized.Spec, NormalizationVersion: spec.Version3,
			SpecDigest: normalized.Digest, ComponentFingerprints: []*ioriv1.ComponentFingerprint{{ComponentId: component, Fingerprint: definition}}},
	}
	renderer, err := deploymentrender.NewJobRenderer(deploymentrender.JobRendererConfig{
		Scope: scope, ControllerID: facts.Controller, ComponentID: component, ClusterID: facts.Cluster,
		NamespaceUID: namespaceUID, ServiceAccountUID: serviceAccountUID, PodCreator: kubeobserve.NativeJobPodCreator,
		PodCreatorUID: "native-job-controller", CarrierImage: "registry.test/platform/launcher@" + digest("b"), RuntimeClassName: "restricted",
		Labels: map[string]string{assignmentWorkloadEnvironmentLabel: address.EnvironmentID}, RunAsUser: 10001, RunAsGroup: 10002,
		ImageSource: cohortFixtureImages{image.Reference: image},
	})
	if err != nil {
		t.Fatal(err)
	}
	input := deploymentrender.NativeLaunchInputs{Bindings: []statusevidence.Binding{}, Render: []effectreadback.WorkloadRenderBinding{},
		SubjectTokenAudience: "urn:kaname:iori:workload", FederationTokenAudience: "https://kaname.test/federation",
		VaultAudience: "urn:iori:vault:profile-11"}
	launchDigest, err := renderer.DeriveNativeLaunchPlan(t.Context(), query, input)
	if err != nil {
		t.Fatal(err)
	}
	plan := effectreadback.WorkloadPlan{
		Scope:  statusevidence.Scope{Address: address, AssignmentGeneration: generation, SpecRevision: revision, ProtectedTargetsDigest: inventoryDigest},
		Target: protected, ComponentID: component, ClusterID: facts.Cluster, NamespaceUID: namespaceUID, ServiceAccountUID: serviceAccountUID,
		ProfileID: "profile-11", ProfileDigest: digest("c"), ACLDigest: digest("d"), LaunchPlanDigest: launchDigest,
		Bindings: input.Bindings, Render: input.Render, VaultAudience: input.VaultAudience,
		DirectDelivery: &effectreadback.DirectDeliveryPlan{ConfigMap: "worker.11", MaterialDigest: digest("e"),
			SubjectTokenAudience: input.SubjectTokenAudience, FederationTokenAudience: input.FederationTokenAudience},
	}
	prepare := func(plan effectreadback.WorkloadPlan) *deploymentrender.ApprovedJobLaunch {
		t.Helper()
		launch, err := renderer.Prepare(t.Context(), query, &deploymentrender.ProtectedJobPlan{Workload: &plan, DefinitionDigest: definition, RunKey: run})
		if err != nil {
			t.Fatal(err)
		}
		return launch
	}
	approved := prepare(plan)
	plan.ProfileID, plan.ProfileDigest = "profile-12", digest("f")
	return approved, prepare(plan)
}

func admitWorkloadFixturePod(t *testing.T, approval launchadmission.DirectApproval, carrier string, pod map[string]any) {
	t.Helper()
	handler, err := launchadmission.New(launchadmission.Config{Namespaces: []string{approval.Namespace}, CarrierImage: carrier,
		DirectApprovals: []launchadmission.DirectApproval{approval}})
	if err != nil {
		t.Fatal(err)
	}
	requestBody := map[string]any{"uid": "fixture", "operation": "CREATE", "namespace": approval.Namespace, "object": pod,
		"kind":     map[string]string{"version": "v1", "kind": "Pod"},
		"resource": map[string]string{"version": "v1", "resource": "pods"}}
	if approval.Job != nil {
		requestBody["userInfo"] = map[string]string{"username": approval.Job.Creator, "uid": approval.Job.CreatorUID}
	}
	raw := cohortFixtureJSON(t, map[string]any{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": requestBody})
	request := httptest.NewRequest(http.MethodPost, "/mutate", bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	reply := httptest.NewRecorder()
	handler.ServeHTTP(reply, request)
	var review struct {
		Response struct {
			Allowed   bool
			PatchType string
			Patch     []byte
		}
	}
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &review) != nil ||
		!review.Response.Allowed || review.Response.PatchType != "JSONPatch" {
		t.Fatalf("admission refused fixture Pod: %s", reply.Body.String())
	}

	var operations []struct {
		Op, Path string
		Value    any
	}
	if err := json.Unmarshal(review.Response.Patch, &operations); err != nil || len(operations) == 0 {
		t.Fatalf("invalid admission patch: %s", review.Response.Patch)
	}
	spec := pod["spec"].(map[string]any)
	app := spec["containers"].([]any)[0].(map[string]any)
	init := spec["initContainers"].([]any)[0].(map[string]any)
	for _, operation := range operations {
		if operation.Op != "add" {
			t.Fatalf("unexpected admission operation %q", operation.Op)
		}
		switch operation.Path {
		case "/spec/initContainers/0/command":
			init["command"] = operation.Value
		case "/spec/initContainers/0/args":
			init["args"] = operation.Value
		case "/spec/initContainers/0/volumeMounts/-":
			init["volumeMounts"] = append(init["volumeMounts"].([]any), operation.Value)
		case "/spec/volumes/-":
			spec["volumes"] = append(spec["volumes"].([]any), operation.Value)
		case "/spec/containers/0/volumeMounts/-":
			app["volumeMounts"] = append(app["volumeMounts"].([]any), operation.Value)
		default:
			t.Fatalf("unexpected admission path %q", operation.Path)
		}
	}
}
