// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/podshape"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

const (
	terminalPodUID     = "91d5417b-6303-440c-a2af-000000000001"
	terminalAuditID    = "34f954a8-e5e0-4aa0-989a-4368d3e90636"
	terminalWebhook    = "validate.launcher.iori.example"
	terminalCreatorUID = "job-controller-service-account"
)

func TestObserveTerminalJobLineageUsesEnrolledOriginalApproval(t *testing.T) {
	ticket, approved, podBody, runtime := terminalApprovalFixture(t)
	for _, test := range []struct {
		name         string
		edit         func(*terminalLineageFixture)
		wantApproval bool
		want         error
	}{
		{name: "original approval and terminal Pod", wantApproval: true},
		{name: "same run in a later assignment", wantApproval: true, want: jobledger.ErrUnavailable, edit: func(f *terminalLineageFixture) {
			f.plan.Selection.Gate.Pair.Generation++
			f.plan.Selection.Gate.Pair.Revision++
			f.plan.Selection.Gate.ControllerID = "successor-controller"
		}},
		{name: "different approved definition", wantApproval: true, want: jobledger.ErrUnavailable, edit: func(f *terminalLineageFixture) {
			f.plan.DefinitionDigest = jobDigest
		}},
		{name: "different approved slot", wantApproval: true, want: jobledger.ErrUnavailable, edit: func(f *terminalLineageFixture) {
			f.plan.Plan.Slot.NamespaceUID = "different-namespace"
		}},
		{name: "unenrolled replacement Job", want: jobledger.ErrUnavailable, edit: func(f *terminalLineageFixture) {
			f.entry.Object.UID = "27d036e6-c77e-4f0e-925b-48ac0590ac37"
		}},
		{name: "native Job with the wrong UID", want: jobledger.ErrUnavailable, edit: func(f *terminalLineageFixture) {
			f.job.UID = "27d036e6-c77e-4f0e-925b-48ac0590ac37"
		}},
		{name: "native Job missing after GC", want: jobledger.ErrUnavailable, edit: func(f *terminalLineageFixture) {
			f.job.Name = ""
		}},
		{name: "Job changes across Pod verification", wantApproval: true, want: jobledger.ErrUnavailable, edit: func(f *terminalLineageFixture) {
			f.closingJobVersion = "43"
		}},
		{name: "missing audit", wantApproval: true, want: jobledger.ErrUnavailable, edit: func(f *terminalLineageFixture) {
			f.event = nil
		}},
		{name: "Pod missing after GC", wantApproval: true, want: jobledger.ErrUnavailable, edit: func(f *terminalLineageFixture) {
			f.podBody = nil
		}},
		{name: "sealed launch differs from the audited Pod", wantApproval: true, want: jobledger.ErrUnavailable, edit: func(f *terminalLineageFixture) {
			f.podBody = bytes.ReplaceAll(f.podBody, []byte(`"runtimeClassName":"protected"`), []byte(`"runtimeClassName":"substitute"`))
			f.event = terminalPodAudit(t, f.podBody, runtime.PodCreator, f.pod.UID, f.job.Namespace)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			physical := jobledger.Physical{Kind: jobledger.PhysicalRun, UID: nativeTemplateJobUID}
			job := kubeobserve.JobObservation{
				Name: ticket.Slot.Name, Namespace: ticket.Slot.Namespace, UID: nativeTemplateJobUID, NamespaceUID: kubeobserve.UID(ticket.Slot.NamespaceUID),
				ResourceVersion: "42", Suspend: new(bool), Succeeded: 1, Conditions: []kubeobserve.JobCondition{{Type: "Complete", Status: "True"}},
			}
			completed := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
			job.CompletionTime = &completed
			pod := TerminalJobPodIdentity{Name: "terminal-pod", UID: terminalPodUID, ResourceVersion: "40"}
			fixture := &terminalLineageFixture{
				entry: jobledger.Entry{Ticket: ticket, State: jobledger.Created, Object: physical},
				plan:  approved, job: job, pod: pod, podBody: podBody,
				event: terminalPodAudit(t, podBody, runtime.PodCreator, pod.UID, job.Namespace),
			}
			if test.edit != nil {
				test.edit(fixture)
			}
			reader := fixture.reader(t, runtime)
			lineage, err := reader.Observe(t.Context(), ticket, physical, job, pod)
			if !errors.Is(err, test.want) || (err != nil && lineage != nil) {
				t.Fatalf("lineage = %v, error = %v, want %v", lineage != nil, err, test.want)
			}
			if read := fixture.selection != (workloadplans.JobPlanSelection{}); read != test.wantApproval ||
				(read && fixture.selection != approved.Selection) {
				t.Fatalf("looked up the wrong immutable approval: %#v, want lookup=%v", fixture.selection, test.wantApproval)
			}
			if test.want == nil && (lineage == nil || lineage.Ticket != ticket || lineage.Job.UID != nativeTemplateJobUID ||
				lineage.Job.ResourceVersion != job.ResourceVersion || lineage.Birth.Controller.UID != nativeTemplateJobUID ||
				lineage.Birth.Pod.UID != pod.UID || lineage.Birth.Pod.ResourceVersion != pod.ResourceVersion ||
				lineage.Birth.AuditID != terminalAuditID || lineage.Profile.ProfileID != "once" ||
				lineage.Launch.ManifestDigest != testManifest || fixture.jobReads.Load() != 2) {
				t.Fatal("lineage missed the exact original approval, retained Job or terminal Pod birth")
			}
		})
	}
}

type terminalLineageFixture struct {
	entry             jobledger.Entry
	plan              workloadplans.ApprovedJobPlan
	selection         workloadplans.JobPlanSelection
	job               kubeobserve.JobObservation
	pod               TerminalJobPodIdentity
	podBody, event    []byte
	closingJobVersion kubeobserve.ResourceVersion
	jobReads          atomic.Int32
	list              func(http.ResponseWriter, *http.Request)
	closingEntry      *jobledger.Entry
	entryReads        int
}

func (f *terminalLineageFixture) Read(_ context.Context, key jobledger.Key) (*jobledger.Entry, error) {
	if key != f.entry.Ticket.Key {
		return nil, nil
	}
	f.entryReads++
	if f.entryReads > 1 && f.closingEntry != nil {
		return f.closingEntry, nil
	}
	return &f.entry, nil
}

func (f *terminalLineageFixture) FindApprovedJobPlan(_ context.Context, selection workloadplans.JobPlanSelection) (*workloadplans.ApprovedJobPlan, error) {
	f.selection = selection
	return &f.plan, nil
}

func (f *terminalLineageFixture) ReadPodCreateAudit(_ context.Context, uid kubeobserve.UID) ([]byte, error) {
	if uid != f.pod.UID {
		return nil, nil
	}
	return bytes.Clone(f.event), nil
}

func (f *terminalLineageFixture) reader(t *testing.T, runtime deploymentrender.JobPodRuntime) *TerminalJobLineageReader {
	t.Helper()
	return f.readerWithFenceAudit(t, runtime, nil)
}

func (f *terminalLineageFixture) readerWithFenceAudit(t *testing.T, runtime deploymentrender.JobPodRuntime, fenceAudit *TerminalJobFenceAuditConfig) *TerminalJobLineageReader {
	t.Helper()
	ticket := f.entry.Ticket
	account := ticket.Scope.Address.AccountID
	namespace := "/api/v1/namespaces/" + account
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if req.Method != http.MethodGet || req.Header.Get("Authorization") != "Bearer terminal-reader" ||
			(req.URL.RawQuery != "" && req.URL.Path != namespace+"/pods") {
			t.Error("unexpected native request")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch req.URL.Path {
		case namespace:
			_, _ = w.Write(mustJSON(t, map[string]any{"apiVersion": "v1", "kind": "Namespace",
				"metadata": map[string]any{"name": account, "uid": ticket.Slot.NamespaceUID, "resourceVersion": "10"},
				"status":   map[string]string{"phase": "Active"}}))
		case namespace + "/serviceaccounts/" + ticket.Scope.Address.ApplicationID:
			_, _ = w.Write(mustJSON(t, map[string]any{"apiVersion": "v1", "kind": "ServiceAccount",
				"metadata": map[string]any{"name": ticket.Scope.Address.ApplicationID, "namespace": account, "uid": "service-account-uid", "resourceVersion": "12"}}))
		case "/apis/batch/v1/namespaces/" + account + "/jobs/" + ticket.Slot.Name:
			job := f.job
			if job.Name == "" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if f.jobReads.Add(1) > 1 && f.closingJobVersion != "" {
				job.ResourceVersion = f.closingJobVersion
			}
			conditions := make([]map[string]any, 0, len(job.Conditions))
			for _, condition := range job.Conditions {
				conditions = append(conditions, map[string]any{"type": condition.Type, "status": condition.Status,
					"lastTransitionTime": condition.LastTransitionTime})
			}
			status := map[string]any{"active": job.Active, "terminating": job.Terminating,
				"succeeded": job.Succeeded, "failed": job.Failed, "completionTime": job.CompletionTime, "conditions": conditions}
			if job.UncountedPods != 0 {
				status["uncountedTerminatedPods"] = map[string][]kubeobserve.UID{"failed": {otherInventoryPod}}
			}
			_, _ = w.Write(mustJSON(t, map[string]any{"apiVersion": "batch/v1", "kind": "Job",
				"metadata": map[string]any{"name": job.Name, "namespace": account, "uid": job.UID, "resourceVersion": job.ResourceVersion,
					"annotations": map[string]string{kubeobserve.JobCommandAnnotation: ticket.RunMarker,
						kubeobserve.JobKindAnnotation: kubeobserve.JobKindRun, kubeobserve.JobNamespaceUIDAnnotation: ticket.Slot.NamespaceUID},
					"finalizers": []string{kubeobserve.JobRetentionFinalizer}, "labels": runtime.Labels},
				"spec": map[string]any{"suspend": job.Suspend, "parallelism": 1, "completions": 1, "backoffLimit": 0, "completionMode": "NonIndexed",
					"podReplacementPolicy": "Failed", "template": f.plan.Plan.PodTemplate}, "status": status,
			}))
		case namespace + "/pods":
			if f.list == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			f.list(w, req)
		case namespace + "/pods/" + f.pod.Name:
			if len(f.podBody) == 0 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(f.podBody)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	reader, err := NewTerminalJobLineageReader(TerminalJobLineageConfig{
		Scope: ticket.Scope, ComponentID: ticket.Key.ComponentID, ClusterID: ticket.Slot.ClusterID,
		Kubernetes: kubeobserve.PodProvenanceConfig{NamespaceUID: kubeobserve.UID(ticket.Slot.NamespaceUID), Config: kubeobserve.Config{
			Namespace: account, Origin: server.URL, RootCAs: roots, MatchLabels: runtime.Labels, Timeout: 3 * time.Second,
			Credentials: func(context.Context) (string, error) { return "terminal-reader", nil },
		}},
		Runtime: runtime, AuditWebhook: terminalWebhook, Runs: f, Plans: f, Audit: f, FenceAudit: fenceAudit,
	})
	if err != nil {
		t.Fatal(err)
	}
	return reader
}

func terminalApprovalFixture(t *testing.T) (jobledger.Ticket, workloadplans.ApprovedJobPlan, []byte, deploymentrender.JobPodRuntime) {
	t.Helper()
	query, renderer, rawProfile := jobDeliveryFixture(t)
	gate := query.Gate
	evidenceScope := statusevidence.Scope{Address: gate.Scope.Address, AssignmentGeneration: gate.Pair.Generation,
		SpecRevision: gate.Pair.Revision, ProtectedTargetsDigest: gate.Pair.TargetsDigest}
	profile, err := effectreadback.DecodeProtectedJobProfile(rawProfile, evidenceScope,
		store.FenceTarget{Kind: "jobs", TargetID: gate.Scope.TargetID}, query.Key.ComponentID)
	if err != nil {
		t.Fatal(err)
	}
	launch, err := renderer.Prepare(t.Context(), query, &deploymentrender.ProtectedJobPlan{Workload: profile,
		RunKey: query.Key.RunKey, DefinitionDigest: query.DefinitionDigest})
	if err != nil {
		t.Fatal(err)
	}
	_, ticket := testQuery(t)
	ticket.DefinitionDigest, ticket.ChangeDigest = query.DefinitionDigest, launch.ChangeDigest
	input, _, ok := makePlanInput(query)
	if !ok {
		t.Fatal("invalid original plan fixture")
	}
	record := workloadplans.ApprovedJobPlan{
		Selection: workloadplans.JobPlanSelection{Gate: gate, Key: query.Key}, Plan: launch.Plan,
		DefinitionDigest: query.DefinitionDigest, SnapshotDigest: input.Snapshot.SnapshotDigest,
		ChangeDigest: launch.ChangeDigest, ManifestDigest: launch.ManifestDigest, DeliveryProfile: rawProfile,
	}
	direct := launch.DirectApproval()
	direct.Job.CreatorUID = terminalCreatorUID
	runtime := deploymentrender.JobPodRuntime{
		CarrierImage: "registry.example/team/carrier@" + jobDigest, RuntimeClassName: direct.RuntimeClassName,
		PodCreator: direct.Job.Creator, PodCreatorUID: direct.Job.CreatorUID, Labels: map[string]string{"iori": "managed"},
		RunAsUser: direct.RunAsUser, RunAsGroup: direct.RunAsGroup,
	}
	var pod map[string]any
	if err := json.Unmarshal(launch.Plan.PodTemplate, &pod); err != nil {
		t.Fatal(err)
	}
	pod["apiVersion"], pod["kind"] = "v1", "Pod"
	metadata := pod["metadata"].(map[string]any)
	metadata["namespace"], metadata["name"], metadata["uid"] = ticket.Slot.Namespace, "terminal-pod", terminalPodUID
	metadata["resourceVersion"] = "40"
	metadata["ownerReferences"] = []map[string]any{{
		"apiVersion": "batch/v1", "kind": "Job", "name": ticket.Slot.Name,
		"uid": nativeTemplateJobUID, "controller": true, "blockOwnerDeletion": true,
	}}
	labels := metadata["labels"].(map[string]any)
	labels["job-name"], labels["batch.kubernetes.io/job-name"] = ticket.Slot.Name, ticket.Slot.Name
	labels["controller-uid"], labels["batch.kubernetes.io/controller-uid"] = nativeTemplateJobUID, nativeTemplateJobUID
	metadata["finalizers"] = []string{podshape.JobTrackingFinalizer}
	injectTerminalDelivery(t, pod, direct, runtime)
	delete(metadata, "finalizers")
	pod["status"] = map[string]string{"phase": "Succeeded"}
	pod["spec"].(map[string]any)["nodeName"] = "node-a"
	return ticket, record, mustJSON(t, pod), runtime
}

func injectTerminalDelivery(t *testing.T, pod map[string]any, approval launchadmission.DirectApproval, runtime deploymentrender.JobPodRuntime) {
	t.Helper()
	handler, err := launchadmission.New(launchadmission.Config{
		Namespaces: []string{approval.Namespace}, CarrierImage: runtime.CarrierImage,
		DirectApprovals: []launchadmission.DirectApproval{approval},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mutate", bytes.NewReader(mustJSON(t, map[string]any{
		"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": map[string]any{
			"uid": "fixture", "kind": map[string]string{"version": "v1", "kind": "Pod"},
			"resource": map[string]string{"version": "v1", "resource": "pods"}, "operation": "CREATE",
			"namespace": approval.Namespace, "object": pod,
			"userInfo": map[string]string{"username": approval.Job.Creator, "uid": approval.Job.CreatorUID},
		},
	})))
	req.Header.Set("Content-Type", "application/json")
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	var review struct {
		Response struct {
			Allowed bool
			Patch   []byte
		}
	}
	if err := json.Unmarshal(res.Body.Bytes(), &review); err != nil || !review.Response.Allowed {
		t.Fatalf("sealed fixture could not be admitted: %s", res.Body.String())
	}
	var patches []struct {
		Op, Path string
		Value    any
	}
	if err := json.Unmarshal(review.Response.Patch, &patches); err != nil || len(patches) != 7 {
		t.Fatalf("unexpected terminal Pod delivery patch: %s", review.Response.Patch)
	}
	spec := pod["spec"].(map[string]any)
	app := spec["containers"].([]any)[0].(map[string]any)
	installer := spec["initContainers"].([]any)[0].(map[string]any)
	for _, patch := range patches {
		if patch.Op != "add" {
			t.Fatalf("unexpected patch operation %q", patch.Op)
		}
		switch patch.Path {
		case "/spec/initContainers/0/command":
			installer["command"] = patch.Value
		case "/spec/initContainers/0/args":
			installer["args"] = patch.Value
		case "/spec/initContainers/0/volumeMounts/-":
			installer["volumeMounts"] = append(installer["volumeMounts"].([]any), patch.Value)
		case "/spec/volumes/-":
			spec["volumes"] = append(spec["volumes"].([]any), patch.Value)
		case "/spec/containers/0/volumeMounts/-":
			app["volumeMounts"] = append(app["volumeMounts"].([]any), patch.Value)
		default:
			t.Fatalf("unexpected patch path %q", patch.Path)
		}
	}
}

func terminalPodAudit(t *testing.T, pod []byte, creator string, uid kubeobserve.UID, namespace string) []byte {
	t.Helper()
	create := editInventoryPod(t, pod, func(object, metadata map[string]any) {
		delete(object, "status")
		delete(object["spec"].(map[string]any), "nodeName")
		metadata["finalizers"] = []string{podshape.JobTrackingFinalizer}
	})
	digest, err := podshape.FinalCreate(create)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(-time.Hour)
	return mustJSON(t, map[string]any{
		"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "stage": "ResponseComplete",
		"verb": "create", "auditID": terminalAuditID, "requestURI": "/api/v1/namespaces/" + namespace + "/pods",
		"requestReceivedTimestamp": now, "stageTimestamp": now.Add(time.Second),
		"user":           map[string]string{"username": creator, "uid": terminalCreatorUID},
		"objectRef":      map[string]string{"resource": "pods", "namespace": namespace},
		"responseStatus": map[string]int{"code": http.StatusCreated},
		"annotations":    map[string]string{terminalWebhook + "/" + podshape.AuditAnnotationKeyForPod(string(uid)): digest},
	})
}
