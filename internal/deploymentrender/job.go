// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"

	"github.com/gowebpki/jcs"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	jobTargetKind  = "jobs"
	maxJobTemplate = 512 << 10 // Native Job journal admission limit.
)

var jobPodCreator = regexp.MustCompile(`^[!-~]{1,253}$`)

// JobRendererConfig pins the installed Job owner, runtime and application
// identity. The journal determines the native Job name from the selected run.
type JobRendererConfig struct {
	Scope                                      jobledger.Scope
	ControllerID, ComponentID                  string
	ClusterID, NamespaceUID, ServiceAccountUID string
	PodCreator, PodCreatorUID                  string
	CarrierImage, RuntimeClassName             string
	Labels                                     map[string]string
	RunAsUser, RunAsGroup                      int64
	ImageSource                                ImageSource
}

type JobRenderer struct{ config JobRendererConfig }

// ProtectedJobPlan is the sealed delivery profile and exact pre-default
// template commitment for one Job run of the current declaration.
type ProtectedJobPlan struct {
	Workload                 *effectreadback.WorkloadPlan
	RunKey, DefinitionDigest string
	ChangeDigest             string
}

// ApprovedJobLaunch supplies the canonical PodTemplate to Job Start. The
// declared digest remains in Plan.ImageDigest for status and outcome checks.
type ApprovedJobLaunch struct {
	Plan                         jobledger.Plan
	ChangeDigest, ManifestDigest string
	pod                          *ApprovedLaunch
}

func NewJobRenderer(cfg JobRendererConfig) (*JobRenderer, error) {
	if !validJobScope(cfg.Scope) || !identifier.MatchString(cfg.ControllerID) || !dnsLabel.MatchString(cfg.ComponentID) ||
		!identifier.MatchString(cfg.ClusterID) || !identifier.MatchString(cfg.NamespaceUID) || !identifier.MatchString(cfg.ServiceAccountUID) ||
		cfg.ImageSource == nil {
		return nil, jobDenied("invalid installed Job scope or launcher runtime")
	}
	if err := validateJobPodRuntime(JobPodRuntime{CarrierImage: cfg.CarrierImage, RuntimeClassName: cfg.RuntimeClassName,
		PodCreator: cfg.PodCreator, PodCreatorUID: cfg.PodCreatorUID, Labels: cfg.Labels,
		RunAsUser: cfg.RunAsUser, RunAsGroup: cfg.RunAsGroup}); err != nil {
		return nil, err
	}
	cfg.Labels = maps.Clone(cfg.Labels)
	return &JobRenderer{config: cfg}, nil
}

// Prepare derives the materialized PodTemplate for an approval producer. The
// producer seals its ChangeDigest before the Job owner may use Render.
func (r *JobRenderer) Prepare(ctx context.Context, query controllertarget.JobPlanQuery, plan *ProtectedJobPlan) (*ApprovedJobLaunch, error) {
	if plan == nil || plan.ChangeDigest != "" {
		return nil, jobDenied("Job template preparation requires inputs before template approval")
	}
	return r.render(ctx, query, plan)
}

// Render resolves the exact PodTemplate for an already sealed Job approval.
func (r *JobRenderer) Render(ctx context.Context, query controllertarget.JobPlanQuery, plan *ProtectedJobPlan) (*ApprovedJobLaunch, error) {
	if plan == nil || !sha256Value.MatchString(plan.ChangeDigest) {
		return nil, jobDenied("sealed Job PodTemplate digest is required")
	}
	launch, err := r.render(ctx, query, plan)
	if err != nil {
		return nil, err
	}
	if launch.ChangeDigest != plan.ChangeDigest {
		return nil, jobDenied("derived Job PodTemplate differs from the sealed approval")
	}
	return launch, nil
}

// DeriveNativeLaunchPlan commits to the selected Job and verified OCI launch
// before the immutable delivery material and protected template are sealed.
func (r *JobRenderer) DeriveNativeLaunchPlan(ctx context.Context, q controllertarget.JobPlanQuery, input NativeLaunchInputs) (string, error) {
	if !r.selects(q) || input.Bindings == nil || input.Render == nil {
		return "", jobDenied("invalid native Job selection or delivery inputs")
	}
	component, err := selectedJob(q)
	if err != nil {
		return "", err
	}
	plan := &effectreadback.WorkloadPlan{Bindings: input.Bindings, Render: input.Render, VaultAudience: input.VaultAudience,
		DirectDelivery: &effectreadback.DirectDeliveryPlan{SubjectTokenAudience: input.SubjectTokenAudience,
			FederationTokenAudience: input.FederationTokenAudience, JobMigration: input.JobMigration}}
	launch, err := r.resolveLaunch(ctx, q, component, plan)
	return launch.digest, err
}

func (r *JobRenderer) selects(q controllertarget.JobPlanQuery) bool {
	return r != nil && validJobSelection(q) && q.Gate.Scope == r.config.Scope && q.Gate.ControllerID == r.config.ControllerID &&
		q.Key.ComponentID == r.config.ComponentID
}

func (r *JobRenderer) render(ctx context.Context, q controllertarget.JobPlanQuery, approval *ProtectedJobPlan) (*ApprovedJobLaunch, error) {
	if !r.selects(q) || q.Key.RunKey != approval.RunKey || q.DefinitionDigest != approval.DefinitionDigest {
		return nil, jobDenied("the selected run differs from the installed Job scope or approval")
	}
	if !r.matchesPlan(q, approval.Workload) {
		return nil, jobDenied("approved Job plan does not match the placement, ServiceAccount or Vault profile")
	}
	component, err := selectedJob(q)
	if err != nil {
		return nil, err
	}
	plan := approval.Workload
	launch, err := r.resolveLaunch(ctx, q, component, plan)
	if err != nil {
		return nil, err
	}
	if launch.digest != plan.LaunchPlanDigest {
		return nil, jobDenied("derived Job launch digest differs from the approved digest")
	}
	cfg := r.config
	pod := podTemplateConfig{
		namespace: cfg.Scope.Address.AccountID, serviceAccount: cfg.Scope.Address.ApplicationID,
		carrierImage: cfg.CarrierImage, runtimeClass: cfg.RuntimeClassName, readOnlyRootFilesystem: true,
		labels: cfg.Labels, runAsUser: cfg.RunAsUser, runAsGroup: cfg.RunAsGroup,
	}
	raw, err := json.Marshal(pod.template(component, plan, launch.image, launch.entries, launch.argv))
	if err != nil {
		return nil, jobUnavailable("cannot encode the approved Job PodTemplate")
	}
	template, err := jcs.Transform(raw)
	if err != nil || len(template) > maxJobTemplate {
		return nil, jobUnavailable("cannot canonicalize the approved Job PodTemplate")
	}
	approvedPod, err := newApprovedPod(pod, template, plan, launch.image)
	if err != nil || ctx.Err() != nil {
		return nil, jobUnavailable("cannot read the approved Job launch shape")
	}
	name := jobledger.JobName(q.Key)
	approvedPod.direct.Job = &launchadmission.DirectJobApproval{Name: name, Creator: cfg.PodCreator, CreatorUID: cfg.PodCreatorUID}
	return &ApprovedJobLaunch{
		Plan: jobledger.Plan{
			Slot: jobledger.Slot{ClusterID: cfg.ClusterID, Namespace: pod.namespace,
				NamespaceUID: cfg.NamespaceUID, Name: name},
			ImageDigest: launch.declaredDigest, PodTemplate: template,
		},
		ChangeDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(template)), ManifestDigest: launch.image.ManifestDigest, pod: approvedPod,
	}, nil
}

type jobLaunchInputs struct {
	declaredDigest, digest string
	image                  registry.LaunchImage
	entries                []effectreadback.WorkloadRenderBinding
	argv                   []string
}

func (r *JobRenderer) resolveLaunch(ctx context.Context, q controllertarget.JobPlanQuery, component *ioriv1.ComponentSpec,
	plan *effectreadback.WorkloadPlan,
) (jobLaunchInputs, error) {
	var empty jobLaunchInputs
	if ctx == nil || ctx.Err() != nil {
		return empty, jobUnavailable("Job launch context is unavailable")
	}
	entries, err := renderBindings(component.Bindings, plan)
	wantsMigration := component.GetDatabaseMigration() != nil
	if err != nil || plan.DirectDelivery == nil ||
		wantsMigration != plan.DirectDelivery.JobMigration.Valid() || !jobMigrationBindingsMatch(plan) {
		return empty, jobDenied("approved Job bindings differ from the current declaration")
	}
	declared, err := spec.ParseImage(component.Image)
	if err != nil || !validImageReference(component.Image) {
		return empty, jobDenied("invalid declared Job image")
	}
	image, err := r.config.ImageSource.ReadLaunchImage(ctx, component.Image, platform)
	if err != nil || ctx.Err() != nil || image.Reference != component.Image || image.Platform != platform {
		return empty, jobUnavailable("verified Job launch image is unavailable")
	}
	argv, err := registry.ResolveOCIArgv(image.Config, image.ConfigDigest, component.Command, component.Args)
	if err != nil {
		return empty, jobUnavailable("the approved Job image cannot resolve a valid launcher argv")
	}
	digest, err := ProtectedJobLaunchPlanDigest(q, image, r.config.CarrierImage, entries, argv, *plan.DirectDelivery, plan.VaultAudience)
	if err != nil {
		return empty, jobDenied("invalid protected Job launch digest inputs")
	}
	return jobLaunchInputs{declaredDigest: declared.Digest, image: image, entries: entries, argv: argv, digest: digest}, nil
}

func (r *JobRenderer) matchesPlan(q controllertarget.JobPlanQuery, plan *effectreadback.WorkloadPlan) bool {
	if plan == nil || plan.DirectDelivery == nil {
		return false
	}
	scope := statusevidence.Scope{Address: q.Gate.Scope.Address, AssignmentGeneration: q.Gate.Pair.Generation,
		SpecRevision: q.Gate.Pair.Revision, ProtectedTargetsDigest: q.Gate.Pair.TargetsDigest}
	target := store.FenceTarget{Kind: jobTargetKind, TargetID: q.Gate.Scope.TargetID}
	return plan.Scope == scope && plan.Target == target && plan.ComponentID == r.config.ComponentID &&
		plan.ClusterID == r.config.ClusterID && plan.NamespaceUID == r.config.NamespaceUID && plan.ServiceAccountUID == r.config.ServiceAccountUID &&
		profileID.MatchString(plan.ProfileID) && sha256Value.MatchString(plan.ProfileDigest) && sha256Value.MatchString(plan.ACLDigest) &&
		plan.VaultAuthMount == "" && plan.VaultRole == "" && plan.Bindings != nil && plan.Render != nil &&
		workloaddelivery.ValidConfigMapName(plan.DirectDelivery.ConfigMap) && workloaddelivery.ValidMaterialDigest(plan.DirectDelivery.MaterialDigest) &&
		workloaddelivery.ValidFederatedAudiences(plan.DirectDelivery.SubjectTokenAudience, plan.DirectDelivery.FederationTokenAudience, plan.VaultAudience)
}

func selectedJob(q controllertarget.JobPlanQuery) (*ioriv1.ComponentSpec, error) {
	inventory, digest, ok := store.CanonicalFenceTargets(q.ProtectedTargets)
	want := store.FenceTarget{Kind: jobTargetKind, TargetID: q.Gate.Scope.TargetID}
	if !ok || digest != q.Gate.Pair.TargetsDigest || !slices.Equal(inventory, q.ProtectedTargets) || !slices.Contains(inventory, want) {
		return nil, jobDenied("the current inventory does not contain the protected Job target")
	}
	current := q.Current
	version := current.GetNormalizationVersion()
	if current.GetRevision() != q.Gate.Pair.Revision || (version != spec.Version3 && version != spec.Version4) ||
		len(current.ProtoReflect().GetUnknown()) != 0 {
		return nil, jobDenied("the current snapshot differs from the selected Job revision")
	}
	normalized, err := spec.NormalizeV1(current.GetSpec(), version)
	if err != nil || normalized.Digest != current.GetSpecDigest() || !proto.Equal(normalized.Spec, current.GetSpec()) ||
		len(normalized.Spec.GetComponents()) != len(current.GetComponentFingerprints()) {
		return nil, jobDenied("the selected Job snapshot differs from the saved specification")
	}
	var job *ioriv1.ComponentSpec
	for i, component := range normalized.Spec.GetComponents() {
		id := component.GetComponentId()
		fingerprint := current.GetComponentFingerprints()[i]
		if fingerprint.GetComponentId() != id || fingerprint.GetFingerprint() != normalized.ComponentFingerprints[id] {
			return nil, jobDenied("the Job snapshot fingerprint differs from its declaration")
		}
		if id == q.Key.ComponentID {
			job = component
		}
	}
	if job.GetKind() != "job" || job.GetRunKey() != q.Key.RunKey || normalized.ComponentFingerprints[q.Key.ComponentID] != q.DefinitionDigest {
		return nil, jobDenied("the selected Job run differs from the current declaration")
	}
	return job, nil
}

func validJobScope(scope jobledger.Scope) bool {
	address := scope.Address
	return identifier.MatchString(scope.InstallationID) && identifier.MatchString(scope.OwnerID) &&
		identifier.MatchString(scope.TargetID) && dnsLabel.MatchString(address.AccountID) && identifier.MatchString(address.ProjectID) &&
		jwsv1.ValidApplicationID(address.ApplicationID) && jwsv1.ValidEnvironmentID(address.EnvironmentID)
}

func validJobSelection(q controllertarget.JobPlanQuery) bool {
	gate, key := q.Gate, q.Key
	return gate.Open && gate.Pair.Generation > 0 && gate.Pair.Revision > 0 && sha256Value.MatchString(gate.Pair.TargetsDigest) &&
		validJobScope(gate.Scope) && identifier.MatchString(gate.ControllerID) && key.InstallationID == gate.Scope.InstallationID &&
		key.Address == gate.Scope.Address && dnsLabel.MatchString(key.ComponentID) && identifier.MatchString(key.RunKey) &&
		sha256Value.MatchString(q.DefinitionDigest)
}

// ProtectedJobLaunchPlanDigest binds the scopes of the Job run and its
// federated OCI launch. MaterialDigest and ChangeDigest can be sealed only
// after this digest is available to the delivery configuration and template.
func ProtectedJobLaunchPlanDigest(q controllertarget.JobPlanQuery, image registry.LaunchImage, carrier string,
	bindings []effectreadback.WorkloadRenderBinding, argv []string, direct effectreadback.DirectDeliveryPlan, vaultAudience string,
) (string, error) {
	if !validJobSelection(q) {
		return "", registry.ErrInvalidLaunch
	}
	payloadDigest, err := FederatedLaunchPlanDigest(image, carrier, bindings, argv, direct, vaultAudience)
	if err != nil {
		return "", err
	}
	gate, key := q.Gate, q.Key
	address := key.Address
	raw, err := json.Marshal(struct {
		Version          int                                    `json:"version"`
		InstallationID   string                                 `json:"installationId"`
		OwnerID          string                                 `json:"ownerId"`
		Target           store.FenceTarget                      `json:"target"`
		AccountID        string                                 `json:"accountId"`
		ProjectID        string                                 `json:"projectId"`
		ApplicationID    string                                 `json:"applicationId"`
		EnvironmentID    string                                 `json:"environmentId"`
		ControllerID     string                                 `json:"controllerId"`
		Generation       string                                 `json:"assignmentGeneration"`
		Revision         string                                 `json:"revision"`
		TargetsDigest    string                                 `json:"protectedTargetsDigest"`
		ComponentID      string                                 `json:"componentId"`
		RunKey           string                                 `json:"runKey"`
		DefinitionDigest string                                 `json:"definitionDigest"`
		PayloadDigest    string                                 `json:"federatedLaunchDigest"`
		JobMigration     workloaddelivery.JobMigrationSelection `json:"jobMigration,omitzero"`
	}{
		Version: 1, InstallationID: key.InstallationID, OwnerID: gate.Scope.OwnerID,
		Target:    store.FenceTarget{Kind: jobTargetKind, TargetID: gate.Scope.TargetID},
		AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
		ControllerID: gate.ControllerID, Generation: strconv.FormatInt(gate.Pair.Generation, 10), Revision: strconv.FormatInt(gate.Pair.Revision, 10),
		TargetsDigest: gate.Pair.TargetsDigest, ComponentID: key.ComponentID, RunKey: key.RunKey,
		DefinitionDigest: q.DefinitionDigest, PayloadDigest: payloadDigest, JobMigration: direct.JobMigration,
	})
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(canonical)), nil
}

// DirectApproval returns the public Pod-shape inputs for the installed
// launch webhook. It contains no Vault locators or projected credentials.
func (a *ApprovedJobLaunch) DirectApproval() launchadmission.DirectApproval {
	if a == nil || a.pod == nil || a.pod.direct == nil {
		return launchadmission.DirectApproval{}
	}
	approval := *a.pod.direct
	approval.ApplicationArgs = slices.Clone(approval.ApplicationArgs)
	job := *approval.Job
	approval.Job = &job
	return approval
}

// VerifyPod compares the persisted final Pod's launch with the sealed
// template. The caller proves its native Job owner, UID and admission audit.
func (a *ApprovedJobLaunch) VerifyPod(raw json.RawMessage) error {
	if a == nil {
		return jobDenied("missing approved Job launch")
	}
	actual, err := a.pod.verifyPod(raw)
	if err != nil {
		return jobDenied("persisted Job Pod differs from the approved launch")
	}
	for key, want := range a.pod.expected.Metadata.Labels {
		if got, exists := actual.Metadata.Labels[key]; !exists || got != want {
			return jobDenied("persisted Job Pod labels differ from the approved launch")
		}
	}
	return nil
}

func jobDenied(reason string) error { return fmt.Errorf("%s: %w", reason, jobledger.ErrDenied) }

func jobUnavailable(reason string) error {
	return fmt.Errorf("%s: %w", reason, jobledger.ErrUnavailable)
}
