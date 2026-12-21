// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/podshape"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const jobProofCreator = "system:serviceaccount:kube-system:job-controller"

func TestJobApprovalObserverJoinsBirthRunAndFreshACL(t *testing.T) {
	for _, test := range []struct {
		name        string
		empty       bool
		change      func(*jobProvenanceFixture)
		unavailable bool
	}{
		{name: "approved Pending Job pod"},
		{name: "approved empty profile still verifies both ACL reads", empty: true},
		{name: "same service account used by Deployment", change: func(f *jobProvenanceFixture) {
			f.pod["metadata"].(map[string]any)["ownerReferences"] = []any{provenanceOwner("ReplicaSet", "worker-77", brokerUID("5"))}
		}},
		{name: "recreated Job UID is not the active durable run", change: func(f *jobProvenanceFixture) {
			f.pod["metadata"].(map[string]any)["ownerReferences"].([]any)[0].(map[string]any)["uid"] = brokerUID("9")
		}},
		{name: "stale run key with old slot name", change: func(f *jobProvenanceFixture) { f.delivery.Run.Key.RunKey += "-stale" }},
		{name: "profile digest from another installation", change: func(f *jobProvenanceFixture) {
			f.delivery.Profile.ProfileDigest = provenanceDigest("9")
		}},
		{name: "native ACL projection changes between reads", empty: true, change: func(f *jobProvenanceFixture) {
			f.changeProjection = true
		}},
		{name: "revoked ACL observed during active Job read", change: func(f *jobProvenanceFixture) { f.revokeProjection = true }},
		{name: "foreign Job UID echoed by the projection", change: func(f *jobProvenanceFixture) { f.foreignProjection = true }},
		{name: "material no longer installed", change: func(f *jobProvenanceFixture) { f.materialMissing = true }},
		{name: "current active Job owner unavailable", unavailable: true, change: func(f *jobProvenanceFixture) {
			f.activeError = jobledger.ErrUnavailable
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newJobProvenanceFixture(t, test.empty)
			if test.change != nil {
				test.change(f)
			}
			observer, err := NewJobApprovalObserver(f.config(t))
			if err != nil {
				t.Fatal(err)
			}
			approved, err := observer.ObserveDelivery(t.Context(), f.query)
			if test.change != nil {
				if approved != nil || test.unavailable && !errors.Is(err, ErrApprovalUnavailable) || !test.unavailable && err != nil {
					t.Fatalf("Job proof returned %+v, error %v", approved, err)
				}
				return
			}
			run := f.delivery.Run
			if err != nil || approved == nil || approved.Bindings == nil || approved.Job.UID != f.jobUID ||
				approved.Job.Name != run.Slot.Name || approved.Job.RunKey != run.Key.RunKey ||
				approved.Job.DefinitionDigest != run.DefinitionDigest || approved.Job.ChangeDigest != run.ChangeDigest ||
				approved.PodOwnerUID != f.jobUID || approved.RootControllerUID != f.jobUID || approved.AuditID != brokerUID("4") ||
				f.activeReads != 1 || f.projectionReads != 2 || f.materialReads != 1 {
				t.Fatalf("Job provenance or current proof was lost: %+v, %v", approved, err)
			}
			want, ok := f.delivery.Profile.DeliveryBindings()
			if !ok || !slices.Equal(approved.Bindings, want) || test.empty != (len(approved.Bindings) == 0) {
				t.Fatal("approved bindings differ from the privately sealed profile")
			}
			if test.empty {
				return
			}
			req := workloadgrant.Request{AttemptID: brokerUID("8"), Approval: approved.Approval, Endpoint: observer.cfg.Vault,
				Reference: want[0].Reference, Keys: []string{want[0].Key}}
			allowed, err := observer.ConfirmWorkloadRead(t.Context(), req, f.query.MaterialDigest)
			if err != nil || !allowed || f.activeReads != 2 || f.projectionReads != 4 {
				t.Fatalf("independent guard observation did not confirm: %t, %v", allowed, err)
			}
			req.Approval.Job.UID = brokerUID("9")
			allowed, err = observer.ConfirmWorkloadRead(t.Context(), req, f.query.MaterialDigest)
			if err != nil || allowed {
				t.Fatalf("proof for another Job UID was accepted: %t, %v", allowed, err)
			}
		})
	}
}

func TestJobApprovalObserverConfirmsRegisteredPodRemotely(t *testing.T) {
	for _, tc := range []struct {
		name       string
		change     func(*jobledger.NativeJobPodReceipt)
		matched    bool
		confirmErr error
		wantCalls  int
		wantErr    error
	}{
		{name: "confirmed with migration evidence", matched: true, wantCalls: 1},
		{name: "persisted Pod differs", wantCalls: 1},
		{name: "unconfirmed controller result", confirmErr: ErrApprovalDenied, wantCalls: 1, wantErr: ErrApprovalUnavailable},
		{name: "different registered Pod", change: func(r *jobledger.NativeJobPodReceipt) { r.Query.PodUID = brokerUID("9") }},
		{name: "incomplete registered shape", change: func(r *jobledger.NativeJobPodReceipt) { r.Admission.ShapeDigest = "" }, wantErr: ErrApprovalUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selection := workloaddelivery.JobMigrationSelection{DecisionID: brokerUID("8"), ApprovalDigest: provenanceDigest("6")}
			f := newJobProvenanceFixtureForInstallation(t, true, true, selection)
			f.onKubeRead = func(path string) { t.Errorf("unexpected local Kubernetes read %s", path) }
			cfg := f.config(t)
			cfg.ServiceAccountID, cfg.ClientID = witnessKanameServiceAccount, witnessKanameClient
			cfg.Audit, cfg.AuditWebhook = nil, kubeobserve.NativeJobPodWebhookName
			run, address := f.delivery.Run, cfg.Scope.Address
			expires := timestamppb.New(time.Now().Add(time.Minute))
			cfg.LiveTargets = dynamicPrepareTarget(func(context.Context, string) (*ioriv1.ControllerTarget, error) {
				return nativeJobTestTarget(cfg, run, f.snapshot, expires), nil
			})
			raw, err := json.Marshal(f.pod)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := podshape.FinalCreate(raw)
			if err != nil {
				t.Fatal(err)
			}
			receipt := jobledger.NativeJobPodReceipt{
				Query: jobledger.NativeJobPodQuery{Namespace: address.AccountID, NamespaceUID: f.namespaceUID,
					ServiceAccount: address.ApplicationID, ServiceAccountUID: f.serviceAccountUID, PodName: f.query.PodName, PodUID: f.query.PodUID},
				Run: run, ImageDigest: f.delivery.ImageDigest, ManifestDigest: f.delivery.ManifestDigest,
				Admission: jobledger.PodAttemptCandidate{CreatorName: cfg.Runtime.PodCreator, CreatorUID: cfg.Runtime.PodCreatorUID,
					PodName: f.query.PodName, PodUID: f.query.PodUID, AdmissionUID: brokerUID("4"), ShapeDigest: digest},
			}
			receipt.Run.JobUID = f.jobUID
			if tc.change != nil {
				tc.change(&receipt)
			}
			admissions, calls := 0, 0
			cfg.NativeAdmission = func(_ context.Context, q ApprovalQuery, selected jobledger.ActiveRunQuery) (*jobledger.NativeJobPodReceipt, error) {
				admissions++
				if q != f.query || selected != run || f.materialReads != 1 {
					t.Fatal("registration read did not use the exact approved Pod and Job run")
				}
				return &receipt, nil
			}
			cfg.ConfirmRegisteredPod = func(_ context.Context, q kubeobserve.PodProvenanceQuery, launch *deploymentrender.ApprovedJobLaunch) (bool, error) {
				calls++
				want := kubeobserve.PodProvenanceQuery{Name: f.query.PodName, UID: kubeobserve.UID(f.query.PodUID),
					ServiceAccountName: address.ApplicationID, ServiceAccountUID: kubeobserve.UID(f.serviceAccountUID),
					Owner: kubeobserve.OwnerReference{APIVersion: "batch/v1", Kind: "Job", Controller: true,
						Name: run.Slot.Name, UID: kubeobserve.UID(f.jobUID)},
					FinalCreateDigest: digest}
				if q != want || launch.Plan.Slot != run.Slot || admissions != 1 || f.activeReads != 0 || f.projectionReads != 0 {
					t.Fatalf("confirmation received a different Job Pod or ran outside the registration checks: %+v", q)
				}
				return tc.matched, tc.confirmErr
			}
			if _, err := NewJobApprovalObserver(cfg); !errors.Is(err, ErrApprovalUnavailable) {
				t.Fatalf("accepted both the local transport and remote confirmation: %v", err)
			}
			cfg.Kubernetes.Config = kubeobserve.Config{Namespace: cfg.Kubernetes.Namespace, MatchLabels: cfg.Kubernetes.MatchLabels}
			observer, err := NewJobApprovalObserver(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer observer.CloseIdleConnections()
			got, err := observer.ObserveDelivery(t.Context(), f.query)
			if (got != nil) != tc.matched || !errors.Is(err, tc.wantErr) || admissions != 1 || calls != tc.wantCalls {
				t.Fatalf("approval = %#v, error = %v, admissions = %d, confirmations = %d", got, err, admissions, calls)
			}
			if got != nil && (!got.jobMigration.valid(got.Approval) || got.jobMigration.TemplateDigest != digest ||
				got.Job.UID != f.jobUID || got.AuditID != receipt.Admission.AdmissionUID ||
				f.activeReads != 1 || f.projectionReads != 2) {
				t.Fatalf("approval did not retain the exact registration and closing checks: %#v", got)
			}
		})
	}
}

type jobProvenanceFixture struct {
	*provenanceFixture
	delivery         jobplatform.ProtectedJobDelivery
	snapshot         *ioriv1.SpecSnapshot
	runtime          deploymentrender.JobPodRuntime
	jobUID           string
	activeReads      int
	materialReads    int
	materialMissing  bool
	changeProjection bool
	revokeProjection bool
	activeError      error
}

func newJobProvenanceFixture(t *testing.T, empty bool, migration ...workloaddelivery.JobMigrationSelection) *jobProvenanceFixture {
	t.Helper()
	return newJobProvenanceFixtureForInstallation(t, empty, false, migration...)
}

func newJobProvenanceFixtureForInstallation(t *testing.T, empty, native bool, migration ...workloaddelivery.JobMigrationSelection) *jobProvenanceFixture {
	t.Helper()
	f := newProvenanceFixture(t)
	plan := f.plan
	creatorUID := "native-job-controller"
	if native {
		f.key.InstallationID, f.key.OwnerID, f.key.TargetID = "iori-mvp", "native-jobs", "native-jobs"
		plan.ClusterID = "iori-kind"
		creatorUID = brokerUID("6")
	}
	plan.Target = store.FenceTarget{Kind: "jobs", TargetID: f.key.TargetID}
	inventory, digest, _ := store.CanonicalFenceTargets([]store.FenceTarget{plan.Target})
	plan.Scope.ProtectedTargetsDigest = digest
	application := proto.CloneOf(f.target.Current.Spec)
	component := application.Components[0]
	component.Kind, component.Replicas, component.RunKey = "job", nil, proto.String("run-a")
	if len(migration) == 1 && !migration[0].IsZero() {
		component.DatabaseMigration = &ioriv1.JobDatabaseMigration{EnvironmentId: "ien-00000000000000099", RequestId: "postgres", RegisteredVersion: "initial-1796389931234567"}
		plan.DirectDelivery.JobMigration = migration[0]
	}
	if empty {
		component.Bindings = nil
		plan.Bindings, plan.Render = []statusevidence.Binding{}, []effectreadback.WorkloadRenderBinding{}
	}
	normalized, err := spec.NormalizeV1(application, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	g := jobledger.Gate{Open: true, ControllerID: "controller-a", Pair: jobledger.Pair{Generation: 7, Revision: 11, TargetsDigest: digest},
		Scope: jobledger.Scope{InstallationID: f.key.InstallationID, Address: f.key.Address, OwnerID: f.key.OwnerID, TargetID: f.key.TargetID}}
	key := jobledger.Key{InstallationID: f.key.InstallationID, Address: f.key.Address, ComponentID: plan.ComponentID, RunKey: component.GetRunKey()}
	definition := normalized.ComponentFingerprints[plan.ComponentID]
	query := controllertarget.JobPlanQuery{Gate: g, Key: key, DefinitionDigest: definition, ProtectedTargets: inventory,
		Current: &ioriv1.SpecSnapshot{Revision: 11, NormalizationVersion: spec.Version3, Spec: normalized.Spec, SpecDigest: normalized.Digest,
			ComponentFingerprints: []*ioriv1.ComponentFingerprint{{ComponentId: plan.ComponentID, Fingerprint: definition}}}}
	image := registry.LaunchImage{Reference: component.Image, Platform: "linux/amd64", ManifestDigest: provenanceDigest("1"),
		Config: []byte(`{"config":{"Entrypoint":["/worker"]}}`)}
	image.ConfigDigest = fmt.Sprintf("sha256:%x", sha256.Sum256(image.Config))
	job := &jobProvenanceFixture{provenanceFixture: f, snapshot: query.Current, jobUID: brokerUID("5"),
		runtime: deploymentrender.JobPodRuntime{CarrierImage: "registry.test/tools/launcher@" + provenanceDigest("2"),
			RuntimeClassName: "guarded", PodCreator: jobProofCreator, PodCreatorUID: creatorUID, Labels: f.labels, RunAsUser: 10001, RunAsGroup: 10002}}
	plan.LaunchPlanDigest, err = deploymentrender.ProtectedJobLaunchPlanDigest(query, image, job.runtime.CarrierImage, plan.Render,
		[]string{"/worker"}, *plan.DirectDelivery, plan.VaultAudience)
	if err != nil {
		t.Fatal(err)
	}
	f.query.LaunchPlanDigest = plan.LaunchPlanDigest
	renderer, err := deploymentrender.NewJobRenderer(deploymentrender.JobRendererConfig{
		Scope: g.Scope, ControllerID: g.ControllerID, ComponentID: key.ComponentID, ClusterID: plan.ClusterID, NamespaceUID: plan.NamespaceUID,
		ServiceAccountUID: plan.ServiceAccountUID, PodCreator: job.runtime.PodCreator, PodCreatorUID: job.runtime.PodCreatorUID,
		CarrierImage: job.runtime.CarrierImage, RuntimeClassName: job.runtime.RuntimeClassName, Labels: job.runtime.Labels,
		RunAsUser: job.runtime.RunAsUser, RunAsGroup: job.runtime.RunAsGroup, ImageSource: &provenanceImageSource{image: image},
	})
	if err != nil {
		t.Fatal(err)
	}
	launch, err := renderer.Prepare(t.Context(), query, &deploymentrender.ProtectedJobPlan{Workload: plan, RunKey: key.RunKey, DefinitionDigest: definition})
	if err != nil {
		t.Fatal(err)
	}
	job.delivery = jobplatform.ProtectedJobDelivery{Run: jobledger.ActiveRunQuery{Gate: g, Key: key, DefinitionDigest: definition,
		ChangeDigest: launch.ChangeDigest, Slot: launch.Plan.Slot}, Profile: plan, PodTemplate: launch.Plan.PodTemplate,
		ImageDigest: launch.Plan.ImageDigest, ManifestDigest: launch.ManifestDigest}
	var pod map[string]any
	if err := json.Unmarshal(launch.Plan.PodTemplate, &pod); err != nil {
		t.Fatal(err)
	}
	pod["apiVersion"], pod["kind"] = "v1", "Pod"
	meta := pod["metadata"].(map[string]any)
	meta["name"], meta["namespace"], meta["uid"], meta["resourceVersion"] = f.query.PodName, f.key.Address.AccountID, f.query.PodUID, "40"
	jobName := launch.Plan.Slot.Name
	meta["ownerReferences"] = []any{map[string]any{"apiVersion": "batch/v1", "kind": "Job", "name": jobName, "uid": job.jobUID, "controller": true}}
	labels := meta["labels"].(map[string]any)
	labels["job-name"], labels["batch.kubernetes.io/job-name"] = jobName, jobName
	labels["controller-uid"], labels["batch.kubernetes.io/controller-uid"] = job.jobUID, job.jobUID
	provenanceAdmit(t, pod, job.runtime.CarrierImage, launch.DirectApproval())
	pod["status"] = map[string]any{"phase": "Pending"}
	f.pod = pod
	return job
}

func (f *jobProvenanceFixture) config(t *testing.T) JobApprovalObserverConfig {
	t.Helper()
	base := f.provenanceFixture.config(t)
	base.Kubernetes.Deployment = nil
	raw, err := json.Marshal(f.pod)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := podshape.FinalCreate(raw)
	if err != nil {
		t.Fatal(err)
	}
	address := f.key.Address
	event := fmt.Sprintf(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","stage":"ResponseComplete","verb":"create",
		"auditID":%q,"requestURI":%q,"requestReceivedTimestamp":"2026-12-06T12:00:00Z","stageTimestamp":"2026-12-06T12:00:01Z",
		"user":{"username":%q,"uid":%q},"objectRef":{"resource":"pods","namespace":%q},"responseStatus":{"code":201},"annotations":{%q:%q}}`,
		brokerUID("4"), "/api/v1/namespaces/"+address.AccountID+"/pods", f.runtime.PodCreator, f.runtime.PodCreatorUID, address.AccountID,
		provenanceWebhook+"/"+podshape.AuditAnnotationKeyForPod(f.query.PodUID), fingerprint)
	return JobApprovalObserverConfig{Scope: f.delivery.Run.Gate.Scope, ControllerID: f.delivery.Run.Gate.ControllerID,
		ComponentID: base.ComponentID, ClusterID: f.plan.ClusterID, ProfileID: "profile-11", ProfileDigest: provenanceDigest("4"),
		ServiceAccountID: base.ServiceAccountID, ServiceAccountUID: f.serviceAccountUID, ClientID: base.ClientID,
		FederationTokenAudience: base.FederationTokenAudience, VaultAudience: f.plan.VaultAudience, Vault: base.Vault,
		Kubernetes: base.Kubernetes, Runtime: f.runtime, AuditWebhook: provenanceWebhook, Plans: f, ActiveJobs: f, Projection: f,
		Material: func(_ context.Context, p *effectreadback.WorkloadPlan) (bool, error) {
			f.materialReads++
			return p == f.plan && !f.materialMissing, nil
		},
		Audit: provenanceAuditRead(func(_ context.Context, uid kubeobserve.UID) ([]byte, error) {
			if string(uid) != f.query.PodUID {
				return nil, ErrApprovalUnavailable
			}
			return []byte(event), nil
		}),
	}
}

func (f *jobProvenanceFixture) ReadCurrentJobDelivery(context.Context) (*jobplatform.ProtectedJobDelivery, error) {
	return &f.delivery, nil
}

func (f *jobProvenanceFixture) ObserveActiveRun(_ context.Context, q jobledger.ActiveRunQuery) error {
	f.activeReads++
	want := f.delivery.Run
	want.JobUID = f.jobUID
	if q != want {
		return jobledger.ErrDenied
	}
	return f.activeError
}

func (f *jobProvenanceFixture) ReadWorkloadProjection(_ context.Context, query WorkloadProjectionQuery) (*WorkloadProjection, error) {
	f.projectionReads++
	run := f.delivery.Run
	digest, ok := jobProjectionFenceDigest(query)
	if !ok || digest != query.FenceInventoryDigest || query.Job.ChangeDigest != run.ChangeDigest ||
		query.Job.RunKey != run.Key.RunKey || query.Job.DefinitionDigest != run.DefinitionDigest || query.Vault.KVMount != "iori" ||
		query.ACLDigest != f.plan.ACLDigest || query.Scope.EnvironmentID != run.Key.Address.EnvironmentID {
		return nil, ErrApprovalUnavailable
	}
	if f.revokeProjection && f.activeReads > 0 {
		return nil, nil
	}
	current := f.projection
	if f.changeProjection && f.activeReads > 0 {
		current.Revision = "18"
	}
	if f.foreignProjection {
		query.Job.UID = brokerUID("9")
	}
	return &WorkloadProjection{Query: query, Expected: current, Applied: current}, nil
}
