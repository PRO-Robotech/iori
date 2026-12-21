// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"errors"
	"maps"
	"strconv"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

type JobDeliveryPlanReader interface {
	ReadCurrentJobDelivery(context.Context) (*jobplatform.ProtectedJobDelivery, error)
}

type ActiveJobReader interface {
	ObserveActiveRun(context.Context, jobledger.ActiveRunQuery) error
}

// JobApprovalObserverConfig pins independent current-plan, Kubernetes birth,
// active-run and applied-ACL readers for one protected Job component.
type JobApprovalObserverConfig struct {
	Scope                                         jobledger.Scope
	ControllerID, ComponentID                     string
	ClusterID, ProfileID, ProfileDigest           string
	ServiceAccountID, ServiceAccountUID, ClientID string
	FederationTokenAudience, VaultAudience        string
	Vault                                         vaultkv.Endpoint
	Kubernetes                                    kubeobserve.PodProvenanceConfig
	Runtime                                       deploymentrender.JobPodRuntime
	AuditWebhook                                  string
	Plans                                         JobDeliveryPlanReader
	ActiveJobs                                    ActiveJobReader
	Projection                                    WorkloadProjectionReader
	Material                                      effectreadback.WorkloadProfileVerifier
	Audit                                         PodCreateAuditReader
	NativeAdmission                               func(context.Context, ApprovalQuery, jobledger.ActiveRunQuery) (*jobledger.NativeJobPodReceipt, error)
	LiveTargets                                   ActiveTargetReader
	// ConfirmRegisteredPod uses the authenticated controller to check the
	// persisted Pod and its approved launch after reading NativeAdmission.
	// A false result without an error is a verified mismatch. With this callback
	// set, Kubernetes supplies only identity.
	ConfirmRegisteredPod func(context.Context, kubeobserve.PodProvenanceQuery, *deploymentrender.ApprovedJobLaunch) (bool, error)
}

type JobApprovalObserver struct {
	cfg      JobApprovalObserverConfig
	pods     *kubeobserve.PodProvenanceReader
	verifier *deploymentrender.SealedJobPodVerifier
}

var _ DeliveryObservation = (*JobApprovalObserver)(nil)

func NewJobApprovalObserver(cfg JobApprovalObserverConfig) (*JobApprovalObserver, error) {
	address, kube := cfg.Scope.Address, cfg.Kubernetes
	if !jwsv1.ValidID(cfg.Scope.InstallationID) || !jwsv1.ValidID(cfg.Scope.OwnerID) || !jwsv1.ValidID(cfg.Scope.TargetID) ||
		!jwsv1.ValidID(cfg.ControllerID) || !reviewLabel.MatchString(cfg.ComponentID) || !jwsv1.ValidID(cfg.ClusterID) ||
		!reviewLabel.MatchString(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) ||
		!jwsv1.ValidID(cfg.ProfileID) || !workloaddelivery.ValidMaterialDigest(cfg.ProfileDigest) ||
		!jwsv1.ValidID(cfg.ServiceAccountID) || !jwsv1.ValidID(cfg.ClientID) || !jwsv1.ValidJTI(cfg.ServiceAccountUID) ||
		!validReviewIssuer(cfg.FederationTokenAudience) || !workloaddelivery.ValidSubjectTokenAudience(cfg.VaultAudience) ||
		cfg.FederationTokenAudience == cfg.VaultAudience || cfg.Vault.AuthMode != vaultkv.AuthProtectedOAuth || cfg.Vault.Validate() != nil ||
		kube.Namespace != address.AccountID || !jwsv1.ValidJTI(string(kube.NamespaceUID)) || kube.Deployment != nil ||
		(cfg.LiveTargets != nil && !installedApprovalReaders(cfg.LiveTargets)) ||
		!installedApprovalReaders(cfg.Plans, cfg.ActiveJobs, cfg.Projection, cfg.Material) ||
		((cfg.NativeAdmission != nil) == installedApprovalReaders(cfg.Audit)) ||
		(cfg.NativeAdmission != nil && (cfg.LiveTargets == nil || cfg.Scope.InstallationID != "iori-mvp" || cfg.ClusterID != "iori-kind" ||
			cfg.Scope.OwnerID != "native-jobs" || cfg.Scope.TargetID != "native-jobs" || cfg.AuditWebhook != kubeobserve.NativeJobPodWebhookName ||
			cfg.Runtime.PodCreator != kubeobserve.NativeJobPodCreator || !jwsv1.ValidJTI(cfg.Runtime.PodCreatorUID))) {
		return nil, ErrApprovalUnavailable
	}
	var pods *kubeobserve.PodProvenanceReader
	if cfg.ConfirmRegisteredPod == nil {
		var err error
		pods, err = kubeobserve.NewPodProvenanceReader(kube)
		if err != nil {
			return nil, ErrApprovalUnavailable
		}
	} else if cfg.NativeAdmission == nil || !validRemotePodObservationConfig(kube.Config) || !maps.Equal(kube.MatchLabels, cfg.Runtime.Labels) {
		return nil, ErrApprovalUnavailable
	}
	if _, err := kubeobserve.NewMetadataPodCreateSelector(cfg.AuditWebhook, address.AccountID, cfg.Runtime.PodCreator); err != nil {
		return nil, ErrApprovalUnavailable
	}
	verifier, err := deploymentrender.NewSealedJobPodVerifier(cfg.Runtime)
	if err != nil {
		return nil, ErrApprovalUnavailable
	}
	return &JobApprovalObserver{cfg: cfg, pods: pods, verifier: verifier}, nil
}

func (o *JobApprovalObserver) Installation() ObservationInstallation {
	return ObservationInstallation{InstallationID: o.cfg.Scope.InstallationID, ClusterID: o.cfg.ClusterID,
		FederationAudience: o.cfg.FederationTokenAudience, Vault: o.cfg.Vault, JobTargetID: o.cfg.Scope.TargetID}
}

// CloseIdleConnections releases the request-local Kubernetes connections.
func (o *JobApprovalObserver) CloseIdleConnections() {
	if o != nil && o.pods != nil {
		o.pods.CloseIdleConnections()
	}
}

func (o *JobApprovalObserver) ConfirmWorkloadRead(ctx context.Context, req workloadgrant.Request, proofDigest string) (bool, error) {
	if o == nil {
		return false, ErrApprovalUnavailable
	}
	return confirmWorkloadRead(ctx, req, proofDigest, o.cfg.Vault, o.ObserveDelivery)
}

// ObserveDelivery proves Pod birth from native audit, verifies the sealed Pod
// shape, and resolves the active Job and applied ACL for that exact native UID.
// Any caller-supplied profile and digest are comparison inputs only.
func (o *JobApprovalObserver) ObserveDelivery(ctx context.Context, query ApprovalQuery) (*DeliveryApproval, error) {
	if o == nil || (o.pods == nil && o.cfg.ConfirmRegisteredPod == nil) || ctx == nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	cfg := o.cfg
	if !validReviewDNS(query.PodName) || !jwsv1.ValidJTI(query.PodUID) || query.ProfileID != cfg.ProfileID ||
		!workloaddelivery.ValidMaterialDigest(query.LaunchPlanDigest) || !workloaddelivery.ValidMaterialDigest(query.MaterialDigest) {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, workloaddelivery.MaxPrepareDuration)
	defer cancel()
	approved, err := cfg.Plans.ReadCurrentJobDelivery(ctx)
	if ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	if errors.Is(err, jobledger.ErrDenied) || errors.Is(err, jobledger.ErrStale) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrApprovalUnavailable
	}
	if approved == nil || !o.matchesPlan(approved.Run, approved.Profile, query) {
		return nil, nil
	}
	plan, run := approved.Profile, approved.Run
	var enrollment jobEnrollment
	if cfg.LiveTargets != nil {
		enrollment, err = o.liveJobEnrollment(ctx, run)
		if err != nil || enrollment.expires.IsZero() {
			return nil, err
		}
		var cancelEnrollment context.CancelFunc
		ctx, cancelEnrollment = context.WithDeadline(ctx, enrollment.expires)
		defer cancelEnrollment()
	}
	material, err := cfg.Material(ctx, plan)
	if err != nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	if !material {
		return nil, nil
	}
	launch, err := o.verifier.Open(run, plan, approved.PodTemplate, approved.ImageDigest, approved.ManifestDigest)
	if err != nil {
		return nil, ErrApprovalUnavailable
	}
	bindings, ok := plan.DeliveryBindings()
	if !ok {
		return nil, ErrApprovalUnavailable
	}
	birth, err := o.observePod(ctx, query, run, launch)
	if err != nil || birth == nil {
		return nil, err
	}
	run.JobUID = birth.controllerUID
	job := workloadgrant.JobProvenance{OwnerID: cfg.Scope.OwnerID, TargetID: cfg.Scope.TargetID,
		ControllerID: cfg.ControllerID, RunKey: run.Key.RunKey, DefinitionDigest: run.DefinitionDigest,
		ChangeDigest: run.ChangeDigest, Name: run.Slot.Name, UID: run.JobUID}
	address := cfg.Scope.Address
	scope := workloaddelivery.Scope{InstallationID: cfg.Scope.InstallationID, ClusterID: cfg.ClusterID, AccountID: address.AccountID,
		ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
		ComponentID: cfg.ComponentID, NamespaceUID: plan.NamespaceUID, ServiceAccountUID: cfg.ServiceAccountUID,
		ProfileID: cfg.ProfileID, ProfileDigest: cfg.ProfileDigest, LaunchPlanDigest: plan.LaunchPlanDigest,
		VaultNamespace: cfg.Vault.Namespace, AssignmentGeneration: strconv.FormatInt(run.Gate.Pair.Generation, 10),
		Revision: strconv.FormatInt(run.Gate.Pair.Revision, 10)}
	projectionQuery := WorkloadProjectionQuery{Scope: scope, Vault: cfg.Vault, FenceTargetID: cfg.Scope.TargetID,
		ProtectedTargetsDigest: run.Gate.Pair.TargetsDigest, MaterialDigest: query.MaterialDigest, ACLDigest: plan.ACLDigest,
		VaultAudience: cfg.VaultAudience, ServiceAccountID: cfg.ServiceAccountID, ClientID: cfg.ClientID, Job: job}
	digest, ok := jobProjectionFenceDigest(projectionQuery)
	if !ok {
		return nil, ErrApprovalUnavailable
	}
	projectionQuery.FenceInventoryDigest = digest
	projection, err := readProjection(ctx, cfg.Projection, projectionQuery)
	if err != nil || !projection.Valid() {
		return nil, err
	}
	if err := cfg.ActiveJobs.ObserveActiveRun(ctx, run); err != nil || ctx.Err() != nil {
		if ctx.Err() == nil && (errors.Is(err, jobledger.ErrDenied) || errors.Is(err, jobledger.ErrStale)) {
			return nil, nil
		}
		return nil, ErrApprovalUnavailable
	}
	current, err := readProjection(ctx, cfg.Projection, projectionQuery)
	if err != nil || current != projection {
		return nil, err
	}
	if cfg.LiveTargets != nil {
		currentEnrollment, err := o.liveJobEnrollment(ctx, run)
		if err != nil || currentEnrollment != enrollment {
			return nil, err
		}
	}
	var migration JobMigrationWitness
	if selection := plan.DirectDelivery.JobMigration; !selection.IsZero() {
		if !selection.MatchesBindings(bindings) || !workloaddelivery.ValidMaterialDigest(enrollment.specDigest) {
			return nil, nil
		}
		migration = JobMigrationWitness{Selection: selection, Run: run, Pod: query, ServiceAccountUID: birth.serviceAccountUID,
			AuditID: birth.evidenceID, ImageDigest: approved.ImageDigest, TemplateDigest: birth.templateDigest, SpecDigest: enrollment.specDigest}
	}
	return &DeliveryApproval{jobMigration: migration, Approval: Approval{Query: query, Scope: scope, AuditID: birth.evidenceID,
		PodOwnerUID: job.UID, RootControllerUID: job.UID, FenceTargetID: cfg.Scope.TargetID, Job: job,
		ProtectedTargetsDigest: run.Gate.Pair.TargetsDigest, FenceInventoryDigest: digest, ACLDigest: plan.ACLDigest,
		Projection: projection, ProfileTokenAudience: plan.DirectDelivery.SubjectTokenAudience, VaultAudience: cfg.VaultAudience,
		ServiceAccountID: cfg.ServiceAccountID, ClientID: cfg.ClientID}, Bindings: bindings, enrollmentExpiresAt: enrollment.expires}, nil
}

func (o *JobApprovalObserver) matchesPlan(run jobledger.ActiveRunQuery, plan *effectreadback.WorkloadPlan, query ApprovalQuery) bool {
	cfg := o.cfg
	gate, key, slot := run.Gate, run.Key, run.Slot
	wantScope := statusevidence.Scope{Address: cfg.Scope.Address, AssignmentGeneration: gate.Pair.Generation,
		SpecRevision: gate.Pair.Revision, ProtectedTargetsDigest: gate.Pair.TargetsDigest}
	return run.JobUID == "" && gate.Scope == cfg.Scope && gate.ControllerID == cfg.ControllerID && gate.Open &&
		gate.Pair.Generation > 0 && gate.Pair.Revision > 0 && workloaddelivery.ValidMaterialDigest(gate.Pair.TargetsDigest) &&
		key.InstallationID == cfg.Scope.InstallationID && key.Address == cfg.Scope.Address && key.ComponentID == cfg.ComponentID &&
		jwsv1.ValidID(key.RunKey) && workloaddelivery.ValidMaterialDigest(run.DefinitionDigest) && workloaddelivery.ValidMaterialDigest(run.ChangeDigest) &&
		slot.ClusterID == cfg.ClusterID && slot.Namespace == cfg.Scope.Address.AccountID &&
		slot.NamespaceUID == string(cfg.Kubernetes.NamespaceUID) && slot.Name == jobledger.JobName(key) &&
		plan != nil && plan.Scope == wantScope && plan.Target == (store.FenceTarget{Kind: "jobs", TargetID: cfg.Scope.TargetID}) &&
		plan.ComponentID == cfg.ComponentID && plan.ClusterID == cfg.ClusterID && plan.NamespaceUID == slot.NamespaceUID &&
		plan.ServiceAccountUID == cfg.ServiceAccountUID && plan.ProfileID == cfg.ProfileID && plan.ProfileDigest == cfg.ProfileDigest &&
		plan.LaunchPlanDigest == query.LaunchPlanDigest && plan.VaultRole == "" && plan.VaultAuthMount == "" && plan.VaultAudience == cfg.VaultAudience &&
		workloaddelivery.ValidMaterialDigest(plan.ACLDigest) && plan.DirectDelivery != nil &&
		plan.DirectDelivery.MaterialDigest == query.MaterialDigest && plan.DirectDelivery.FederationTokenAudience == cfg.FederationTokenAudience &&
		workloaddelivery.ValidFederatedAudiences(plan.DirectDelivery.SubjectTokenAudience, cfg.FederationTokenAudience, cfg.VaultAudience)
}

type jobBirth struct {
	controllerUID, serviceAccountUID, templateDigest, evidenceID string
}

func (o *JobApprovalObserver) observePod(ctx context.Context, query ApprovalQuery, run jobledger.ActiveRunQuery,
	launch *deploymentrender.ApprovedJobLaunch,
) (*jobBirth, error) {
	cfg := o.cfg
	if cfg.NativeAdmission != nil {
		return o.observeRegisteredPod(ctx, query, run, launch)
	}
	jobName := run.Slot.Name
	uid := kubeobserve.UID(query.PodUID)
	event, err := cfg.Audit.ReadPodCreateAudit(ctx, uid)
	defer clear(event)
	if err != nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	if len(event) == 0 {
		return nil, nil
	}
	birth, err := o.pods.VerifyAdmittedJobLaunch(ctx, kubeobserve.JobPodProvenanceQuery{
		Name: query.PodName, UID: uid, ServiceAccountName: cfg.Scope.Address.ApplicationID,
		ServiceAccountUID: kubeobserve.UID(cfg.ServiceAccountUID), JobName: jobName, WebhookName: cfg.AuditWebhook,
		Creator: cfg.Runtime.PodCreator, CreatorUID: cfg.Runtime.PodCreatorUID,
	}, event, launch.VerifyPod)
	if errors.Is(err, kubeobserve.ErrPodProvenanceMismatch) || errors.Is(err, kubeobserve.ErrPodShapeMismatch) ||
		errors.Is(err, kubeobserve.ErrInvalidPodCreateAudit) {
		return nil, nil
	}
	if err != nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	if birth.Pod.Name != query.PodName || birth.Pod.UID != uid || birth.Pod.Namespace != cfg.Scope.Address.AccountID ||
		birth.NamespaceUID != cfg.Kubernetes.NamespaceUID || birth.ServiceAccountUID != kubeobserve.UID(cfg.ServiceAccountUID) ||
		birth.Controller.Name != jobName || !jwsv1.ValidJTI(string(birth.Controller.UID)) ||
		!jwsv1.ValidJTI(birth.AuditID) || !workloaddelivery.ValidMaterialDigest(birth.TemplateDigest) {
		return nil, nil
	}
	return &jobBirth{controllerUID: string(birth.Controller.UID), serviceAccountUID: string(birth.ServiceAccountUID),
		templateDigest: birth.TemplateDigest, evidenceID: birth.AuditID}, nil
}

func (o *JobApprovalObserver) observeRegisteredPod(ctx context.Context, query ApprovalQuery, run jobledger.ActiveRunQuery,
	launch *deploymentrender.ApprovedJobLaunch,
) (*jobBirth, error) {
	cfg := o.cfg
	registered, err := cfg.NativeAdmission(ctx, query, run)
	if err != nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	if registered == nil {
		return nil, nil
	}
	exact := registered.Run
	exact.JobUID = ""
	q := jobledger.NativeJobPodQuery{Namespace: run.Slot.Namespace, NamespaceUID: run.Slot.NamespaceUID,
		ServiceAccount: cfg.Scope.Address.ApplicationID, ServiceAccountUID: cfg.ServiceAccountUID, PodName: query.PodName, PodUID: query.PodUID}
	attempt := registered.Admission
	if registered.Query != q || exact != run || registered.ImageDigest != launch.Plan.ImageDigest || registered.ManifestDigest != launch.ManifestDigest ||
		attempt.CreatorName != cfg.Runtime.PodCreator || attempt.CreatorUID != cfg.Runtime.PodCreatorUID ||
		attempt.PodUID != query.PodUID || attempt.PodName != query.PodName || !jwsv1.ValidJTI(attempt.AdmissionUID) {
		return nil, nil
	}
	jobUID := registered.Run.JobUID
	if !jwsv1.ValidJTI(jobUID) || jobUID == query.PodUID || !workloaddelivery.ValidMaterialDigest(attempt.ShapeDigest) {
		return nil, ErrApprovalUnavailable
	}
	owner := kubeobserve.OwnerReference{APIVersion: "batch/v1", Kind: "Job", Controller: true,
		Name: run.Slot.Name, UID: kubeobserve.UID(jobUID)}
	provenance := kubeobserve.PodProvenanceQuery{Name: query.PodName, UID: kubeobserve.UID(query.PodUID),
		ServiceAccountName: q.ServiceAccount, ServiceAccountUID: kubeobserve.UID(q.ServiceAccountUID), Owner: owner,
		FinalCreateDigest: attempt.ShapeDigest}
	if confirm := cfg.ConfirmRegisteredPod; confirm != nil {
		matched, err := confirm(ctx, provenance, launch)
		if err != nil || ctx.Err() != nil {
			return nil, ErrApprovalUnavailable
		}
		if !matched {
			return nil, nil
		}
	} else {
		_, err := o.pods.VerifyRegisteredJobLaunch(ctx, provenance, launch.VerifyPod)
		if ctx.Err() != nil {
			return nil, ErrApprovalUnavailable
		}
		if errors.Is(err, kubeobserve.ErrPodProvenanceMismatch) || errors.Is(err, kubeobserve.ErrPodShapeMismatch) {
			return nil, nil
		}
		if err != nil {
			return nil, ErrApprovalUnavailable
		}
	}
	// The workload proof's existing evidence field carries the validating
	// review UID for the native installation, as for native Deployments.
	return &jobBirth{controllerUID: jobUID, serviceAccountUID: q.ServiceAccountUID,
		templateDigest: attempt.ShapeDigest, evidenceID: attempt.AdmissionUID}, nil
}
