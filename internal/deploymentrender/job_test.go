// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gowebpki/jcs"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/jobadmission"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestRenderProtectedJob(t *testing.T) {
	cfg, query, input := jobRenderFixture(t)
	renderer, err := NewJobRenderer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := renderer.Render(t.Context(), query, input); got != nil || !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("rendering without a template approval returned %+v, %v", got, err)
	}
	prepared, err := renderer.Prepare(t.Context(), query, input)
	if err != nil {
		t.Fatal(err)
	}
	input.ChangeDigest = prepared.ChangeDigest
	launch, err := renderer.Render(t.Context(), query, input)
	if err != nil {
		t.Fatal(err)
	}
	image := cfg.ImageSource.(testImageSource).image
	declared, err := spec.ParseImage(image.Reference)
	if err != nil {
		t.Fatal(err)
	}
	wantSlot := jobledger.Slot{ClusterID: cfg.ClusterID, Namespace: cfg.Scope.Address.AccountID,
		NamespaceUID: cfg.NamespaceUID, Name: jobledger.JobName(query.Key)}
	canonical, err := jcs.Transform(launch.Plan.PodTemplate)
	if err != nil || !bytes.Equal(canonical, launch.Plan.PodTemplate) || !bytes.Equal(canonical, prepared.Plan.PodTemplate) ||
		launch.ChangeDigest != fmt.Sprintf("sha256:%x", sha256.Sum256(canonical)) || launch.ChangeDigest != input.ChangeDigest ||
		launch.Plan.Slot != wantSlot || launch.Plan.ImageDigest != declared.Digest || launch.ManifestDigest != image.ManifestDigest ||
		launch.ManifestDigest == launch.Plan.ImageDigest {
		t.Fatalf("incorrect canonical Job intent: %+v, %v", launch.Plan.Slot, err)
	}
	admission, ok := jobadmission.ReadProtectedTemplate(launch.Plan.PodTemplate, query.Key.Address.ApplicationID)
	if !ok || admission.Image.Digest != launch.ManifestDigest || admission.ProfileID != input.Workload.ProfileID ||
		admission.ProfileDigest != input.Workload.ProfileDigest || admission.LaunchPlanDigest != input.Workload.LaunchPlanDigest ||
		admission.Generation != strconv.FormatInt(query.Gate.Pair.Generation, 10) || admission.Revision != strconv.FormatInt(query.Gate.Pair.Revision, 10) {
		t.Fatalf("Job admission interpreted the sealed scope differently: %+v", admission)
	}

	var pod map[string]any
	if err := json.Unmarshal(launch.Plan.PodTemplate, &pod); err != nil {
		t.Fatal(err)
	}
	metadata, podSpec := pod["metadata"].(map[string]any), pod["spec"].(map[string]any)
	annotations := metadata["annotations"].(map[string]any)
	app := podSpec["containers"].([]any)[0].(map[string]any)
	installer := podSpec["initContainers"].([]any)[0].(map[string]any)
	repository, _, _ := strings.Cut(image.Reference, "@")
	if podSpec["serviceAccountName"] != cfg.Scope.Address.ApplicationID || podSpec["automountServiceAccountToken"] != false ||
		podSpec["restartPolicy"] != "Never" || annotations[workloaddelivery.MaterialDigestAnnotation] != input.Workload.DirectDelivery.MaterialDigest ||
		annotations[workloaddelivery.FederationAudienceAnnotation] != input.Workload.DirectDelivery.FederationTokenAudience ||
		annotations[workloaddelivery.DurableJobPrepareAnnotation] != workloaddelivery.DurableJobPrepareProfile ||
		annotations[LaunchPlanAnnotation] != input.Workload.LaunchPlanDigest || app["image"] != repository+"@"+image.ManifestDigest ||
		!slices.Equal(app["command"].([]any), []any{"/opt/iori-launch-bin/iori-launch"}) ||
		installer["name"] != carrierName || installer["image"] != cfg.CarrierImage || len(podSpec["volumes"].([]any)) != 1 {
		t.Fatal("protected launcher PodTemplate does not match Job Start inputs")
	}
	args := []string{
		"--value-file", "DATABASE_URL=7:" + workloaddelivery.OutputDirectory + "/database.json",
		"--value-file", "MODE=1:" + workloaddelivery.OutputDirectory + "/mode.json",
		"--", "/app", "literal $$(MODE)", "$$$$", "",
	}
	direct := launch.DirectApproval()
	if !slices.Equal(direct.ApplicationArgs, args) || direct.ServiceAccount != cfg.Scope.Address.ApplicationID ||
		direct.Job == nil || direct.Job.Name != wantSlot.Name || direct.Job.Creator != cfg.PodCreator || direct.Job.CreatorUID != cfg.PodCreatorUID {
		t.Fatalf("incorrect literal Job argv or identity: %q", direct.ApplicationArgs)
	}
	direct.ApplicationArgs[0] = "local mutation"
	direct.Job.Name = "local-mutation"
	if !slices.Equal(launch.DirectApproval().ApplicationArgs, args) || launch.DirectApproval().Job.Name != wantSlot.Name {
		t.Fatal("editing the returned approval changed the verified Job launch")
	}

	pod["apiVersion"], pod["kind"] = "v1", "Pod"
	metadata["namespace"], metadata["name"], metadata["uid"] = wantSlot.Namespace, "once-pod", "91d5417b-6303-440c-a2af-000000000001"
	labels := metadata["labels"].(map[string]any)
	const jobUID = "f4cfb4ed-7c6c-48e7-833f-31f28bb1fbb1"
	labels["batch.kubernetes.io/job-name"] = wantSlot.Name
	labels["job-name"] = wantSlot.Name
	labels["batch.kubernetes.io/controller-uid"] = jobUID
	labels["controller-uid"] = jobUID
	metadata["ownerReferences"] = []any{map[string]any{
		"apiVersion": "batch/v1", "kind": "Job", "name": wantSlot.Name, "uid": jobUID, "controller": true, "blockOwnerDeletion": true,
	}}
	mutateApprovedDelivery(t, pod, launch.pod)
	raw, err := json.Marshal(pod)
	if err != nil {
		t.Fatal(err)
	}
	if err := launch.VerifyPod(raw); err != nil {
		t.Fatalf("federated Job pod did not match the approved launch: %v", err)
	}
	verifier, err := NewSealedJobPodVerifier(JobPodRuntime{CarrierImage: cfg.CarrierImage, RuntimeClassName: cfg.RuntimeClassName,
		PodCreator: cfg.PodCreator, PodCreatorUID: cfg.PodCreatorUID, Labels: cfg.Labels, RunAsUser: cfg.RunAsUser, RunAsGroup: cfg.RunAsGroup})
	if err != nil {
		t.Fatal(err)
	}
	run := jobledger.ActiveRunQuery{Gate: query.Gate, Key: query.Key, DefinitionDigest: query.DefinitionDigest,
		ChangeDigest: launch.ChangeDigest, Slot: launch.Plan.Slot}
	restored, err := verifier.Open(run, input.Workload, canonical, declared.Digest, launch.ManifestDigest)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.VerifyPod(raw); err != nil {
		t.Fatalf("Job verifier did not recover the exact protected shape from its seal: %v", err)
	}
	legacy, err := jcs.Transform(bytes.Replace(canonical, []byte(`"iori.pro-robotech.io/job-prepare":"v1",`), nil, 1))
	if err != nil || bytes.Equal(legacy, canonical) {
		t.Fatalf("could not reconstruct the older sealed template: %v", err)
	}
	legacyRun := run
	legacyRun.ChangeDigest = fmt.Sprintf("sha256:%x", sha256.Sum256(legacy))
	if _, err := verifier.Open(legacyRun, input.Workload, legacy, declared.Digest, launch.ManifestDigest); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("legacy Job template was accepted with its original seal: %v", err)
	}
	changed := bytes.ReplaceAll(canonical, []byte("literal"), []byte("substituted"))
	if _, err := verifier.Open(run, input.Workload, changed, declared.Digest, launch.ManifestDigest); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("substituted sealed argv was accepted: %v", err)
	}
	if _, err := verifier.Open(run, input.Workload, canonical, declared.Digest, declared.Digest); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("a declared OCI index was accepted as the approved manifest: %v", err)
	}
	podSpec["restartPolicy"] = "OnFailure"
	raw, err = json.Marshal(pod)
	if err != nil {
		t.Fatal(err)
	}
	if err := launch.VerifyPod(raw); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("mutable retry policy was accepted: %v", err)
	}
}

func TestProtectedJobRendererChecksSealedInputs(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*controllertarget.JobPlanQuery, *ProtectedJobPlan)
	}{
		{"Deployment approval", func(_ *controllertarget.JobPlanQuery, p *ProtectedJobPlan) { p.Workload.Target.Kind = "workloads" }},
		{"another protected target", func(_ *controllertarget.JobPlanQuery, p *ProtectedJobPlan) { p.Workload.Target.TargetID = "other" }},
		{"different approval run key", func(_ *controllertarget.JobPlanQuery, p *ProtectedJobPlan) { p.RunKey = "other" }},
		{"different selected run key", func(q *controllertarget.JobPlanQuery, p *ProtectedJobPlan) { q.Key.RunKey, p.RunKey = "other", "other" }},
		{"different selected definition", func(q *controllertarget.JobPlanQuery, p *ProtectedJobPlan) {
			q.DefinitionDigest, p.DefinitionDigest = testDigest("3"), testDigest("3")
		}},
		{"changed saved fingerprint", func(q *controllertarget.JobPlanQuery, _ *ProtectedJobPlan) {
			q.Current.ComponentFingerprints[0].Fingerprint = testDigest("3")
		}},
		{"changed material", func(_ *controllertarget.JobPlanQuery, p *ProtectedJobPlan) {
			p.Workload.DirectDelivery.MaterialDigest = testDigest("3")
		}},
		{"changed template digest", func(_ *controllertarget.JobPlanQuery, p *ProtectedJobPlan) { p.ChangeDigest = testDigest("3") }},
		{"different ServiceAccount UID", func(_ *controllertarget.JobPlanQuery, p *ProtectedJobPlan) { p.Workload.ServiceAccountUID = "other" }},
		{"missing federation", func(_ *controllertarget.JobPlanQuery, p *ProtectedJobPlan) {
			p.Workload.DirectDelivery.FederationTokenAudience = ""
		}},
		{"physical Vault version changed", func(_ *controllertarget.JobPlanQuery, p *ProtectedJobPlan) { p.Workload.Render[0].VaultKVVersion++ }},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, query, input := jobRenderFixture(t)
			renderer, err := NewJobRenderer(cfg)
			if err != nil {
				t.Fatal(err)
			}
			prepared, err := renderer.Prepare(t.Context(), query, input)
			if err != nil {
				t.Fatal(err)
			}
			input.ChangeDigest = prepared.ChangeDigest
			test.mutate(&query, input)
			if got, err := renderer.Render(t.Context(), query, input); got != nil || !errors.Is(err, jobledger.ErrDenied) {
				t.Fatalf("changed input returned %+v, %v", got, err)
			}
		})
	}
}

func TestJobRendererRejectsInvalidAdmissionPins(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*JobRendererConfig)
	}{
		{"anonymous creator", func(cfg *JobRendererConfig) { cfg.PodCreator = "system:anonymous" }},
		{"missing creator", func(cfg *JobRendererConfig) { cfg.PodCreator = "" }},
		{"malformed creator UID", func(cfg *JobRendererConfig) { cfg.PodCreatorUID = "invalid uid" }},
		{"reserved Kubernetes label", func(cfg *JobRendererConfig) { cfg.Labels["batch.kubernetes.io/controller-uid"] = "other" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, _, _ := jobRenderFixture(t)
			test.mutate(&cfg)
			if renderer, err := NewJobRenderer(cfg); renderer != nil || !errors.Is(err, jobledger.ErrDenied) {
				t.Fatalf("invalid admission pin returned %+v, %v", renderer, err)
			}
		})
	}
}

func TestProtectedJobLaunchDigestAndExplicitEmptyArgs(t *testing.T) {
	cfg, query, input := jobRenderFixture(t)
	image := cfg.ImageSource.(testImageSource).image
	plan := input.Workload
	argv, err := registry.ResolveOCIArgv(image.Config, image.ConfigDigest, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	deployment, err := FederatedLaunchPlanDigest(image, cfg.CarrierImage, plan.Render, argv, *plan.DirectDelivery, plan.VaultAudience)
	if err != nil || deployment == plan.LaunchPlanDigest {
		t.Fatalf("Job and Deployment digest domains overlap: %v", err)
	}
	other := query
	other.Key.RunKey = "run-v2"
	otherDigest, err := ProtectedJobLaunchPlanDigest(other, image, cfg.CarrierImage, plan.Render, argv, *plan.DirectDelivery, plan.VaultAudience)
	if err != nil || otherDigest == plan.LaunchPlanDigest {
		t.Fatalf("runKey did not change the protected digest: %v", err)
	}
	query.Current.Spec.Components[0].Args = &ioriv1.StringValues{}
	setJobRenderSnapshot(t, &query)
	input.DefinitionDigest = query.DefinitionDigest
	argv = []string{"/app"}
	plan.LaunchPlanDigest, err = ProtectedJobLaunchPlanDigest(query, image, cfg.CarrierImage, plan.Render, argv, *plan.DirectDelivery, plan.VaultAudience)
	if err != nil {
		t.Fatal(err)
	}
	renderer, err := NewJobRenderer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := renderer.Prepare(t.Context(), query, input)
	if err != nil {
		t.Fatal(err)
	}
	args := result.DirectApproval().ApplicationArgs
	if !slices.Equal(args[len(args)-2:], []string{"--", "/app"}) {
		t.Fatalf("explicitly empty Job args retained image Cmd: %q", args)
	}
}

func jobRenderFixture(t *testing.T) (JobRendererConfig, controllertarget.JobPlanQuery, *ProtectedJobPlan) {
	t.Helper()
	base, target, workload := directRenderFixture(t)
	job := target.Current.Spec.Components[0]
	job.Kind, job.RunKey = "job", proto.String("run-v1")
	job.Replicas, job.ContainerPort, job.ReadinessProbe = nil, nil, nil
	scope := jobledger.Scope{InstallationID: base.Key.InstallationID, OwnerID: "job-owner", TargetID: "job-target", Address: base.Key.Address}
	protected, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: scope.TargetID}})
	if !ok {
		t.Fatal("invalid fixture inventory")
	}
	query := controllertarget.JobPlanQuery{
		Gate: jobledger.Gate{Scope: scope, ControllerID: "job-controller", Open: true,
			Pair: jobledger.Pair{Generation: 7, Revision: 11, TargetsDigest: digest}},
		Key:              jobledger.Key{InstallationID: scope.InstallationID, Address: scope.Address, ComponentID: job.ComponentId, RunKey: job.GetRunKey()},
		ProtectedTargets: protected, Current: target.Current,
	}
	setJobRenderSnapshot(t, &query)
	workload.Target = protected[0]
	workload.ACLDigest = testDigest("4")
	workload.DirectDelivery.FederationTokenAudience = "https://kaname.test"
	cfg := JobRendererConfig{
		Scope: scope, ControllerID: query.Gate.ControllerID, ComponentID: job.ComponentId,
		ClusterID: base.Object.ClusterID, NamespaceUID: base.Object.NamespaceUID, ServiceAccountUID: base.ServiceAccountUID,
		PodCreator: "system:serviceaccount:kube-system:job-controller", PodCreatorUID: "kube-job-controller-uid",
		CarrierImage: base.CarrierImage, RuntimeClassName: base.RuntimeClassName, Labels: maps.Clone(base.Labels),
		RunAsUser: base.RunAsUser, RunAsGroup: base.RunAsGroup, ImageSource: base.ImageSource,
	}
	workload.Scope = statusevidence.Scope{Address: scope.Address, AssignmentGeneration: query.Gate.Pair.Generation,
		SpecRevision: query.Gate.Pair.Revision, ProtectedTargetsDigest: digest}
	image := cfg.ImageSource.(testImageSource).image
	argv, err := registry.ResolveOCIArgv(image.Config, image.ConfigDigest, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	workload.LaunchPlanDigest, err = ProtectedJobLaunchPlanDigest(query, image, cfg.CarrierImage, workload.Render, argv,
		*workload.DirectDelivery, workload.VaultAudience)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, query, &ProtectedJobPlan{Workload: workload, DefinitionDigest: query.DefinitionDigest, RunKey: query.Key.RunKey}
}

func setJobRenderSnapshot(t *testing.T, query *controllertarget.JobPlanQuery) {
	t.Helper()
	current := query.Current
	normalized, err := spec.NormalizeV1(current.Spec, current.NormalizationVersion)
	if err != nil {
		t.Fatal(err)
	}
	current.Spec, current.SpecDigest = normalized.Spec, normalized.Digest
	current.ComponentFingerprints = nil
	for _, component := range normalized.Spec.Components {
		id := component.GetComponentId()
		current.ComponentFingerprints = append(current.ComponentFingerprints, &ioriv1.ComponentFingerprint{
			ComponentId: id, Fingerprint: normalized.ComponentFingerprints[id],
		})
	}
	query.DefinitionDigest = normalized.ComponentFingerprints[query.Key.ComponentID]
}
