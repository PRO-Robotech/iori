//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type nativeJobObservationConfig struct {
	PodDatabase          Database `json:"podDatabase"`
	PodCreatorUID        string   `json:"podCreatorUid"`
	ProxyCertificateFile string   `json:"proxyCertificateFile"`
}

type nativeJobObservation struct {
	*jobledger.NativeJobPodPostgres
	facts   *proxyJobFacts
	plans   ownerhttp.Config
	policy  *vaultprojection.WorkloadPlanPolicyClient
	targets *vaultgrant.JobTargetClient
	creator string
}

func (o *nativeWorkloadObservation) openJobObservation(ctx context.Context, projection ownerhttp.Config) error {
	cfg := o.config.Job
	if cfg == nil {
		return nil
	}
	if o.installation != "iori-mvp" || o.cluster != "iori-kind" || !jwsv1.ValidJTI(cfg.PodCreatorUID) ||
		!o.config.Render.ReadOnlyRootFilesystem || !validMaterialPath(cfg.ProxyCertificateFile) ||
		cfg.PodDatabase.DSNFile == o.config.PlanDatabase.DSNFile || o.endpoint.Namespace != "" ||
		!installedProxyEndpoint(projection.Origin, projection.PeerURI, installationProxyPolicyOrigin) ||
		!ownerhttp.MatchesPeerURI(projection.ClientCertificate.Leaf, installationProxyInternalURI) {
		return errors.New("native Job delivery needs installed proxy identities and a separate Pod journal reader")
	}
	var err error
	projection.PeerSPKISHA256, err = nativeJobServerPin(cfg.ProxyCertificateFile, projection)
	if err != nil {
		return err
	}
	facts, err := bindProxyJobFacts(ctx, cfg.PodCreatorUID, projection.PeerSPKISHA256, nil)
	if err != nil {
		return err
	}
	projection.ReadClientCertificate = currentAdmissionClientCertificate(o.config.Projection.TLS)
	plans := projection
	plans.Timeout = o.timeout
	policy, err := vaultprojection.NewInstalledWorkloadPlanPolicyClient(projection)
	if err != nil {
		return err
	}
	target := o.target
	target.ReadClientCertificate = currentAdmissionClientCertificate(o.config.Target.TLS)
	targets, err := vaultgrant.NewJobTargetClient(target, o.installation, o.vaultProfile, "native-jobs")
	if err != nil {
		return err
	}
	db := NativeJobIssuanceConfig{Database: cfg.PodDatabase, WAL: o.config.WAL, Timeout: Duration(o.timeout)}
	database, wal, err := db.load(ctx, store.ContractJobPod.Login())
	if err != nil {
		return err
	}
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	reader, err := jobledger.OpenNativeJobPodPostgres(startup, database, wal)
	if err != nil {
		return err
	}
	o.jobs = &nativeJobObservation{NativeJobPodPostgres: reader, facts: facts, plans: plans, policy: policy, targets: targets, creator: cfg.PodCreatorUID}
	return nil
}

type nativeJobRead struct {
	*nativeWorkloadObservation
	receipt jobledger.NativeJobPodReceipt
	plan    *jobplatform.ProtectedJobDelivery
}

func (o *nativeWorkloadObservation) readJob(ctx context.Context, pod workloadfederation.PodBinding, query workloadfederation.ApprovalQuery,
) (*nativeJobRead, workloadPreparationSelection, error) {
	var empty workloadPreparationSelection
	if o.jobs == nil || pod.PodName != query.PodName || pod.PodUID != query.PodUID || query.ProfileID != o.profile.ID {
		return nil, empty, workloadfederation.ErrApprovalDenied
	}
	source := o.jobs.facts.reader()
	if source == nil {
		return nil, empty, workloadfederation.ErrApprovalUnavailable
	}
	identity, err := source.identity(ctx, pod.Namespace, pod.ServiceAccount)
	if err != nil {
		return nil, empty, err
	}
	if identity.ServiceAccountUID != kubeobserve.UID(pod.ServiceAccountUID) {
		return nil, empty, workloadfederation.ErrApprovalDenied
	}
	q := jobledger.NativeJobPodQuery{Namespace: pod.Namespace, NamespaceUID: string(identity.NamespaceUID),
		ServiceAccount: pod.ServiceAccount, ServiceAccountUID: pod.ServiceAccountUID, PodName: pod.PodName, PodUID: pod.PodUID}
	receipt, err := o.jobs.ReadAdmittedPod(ctx, q)
	if err != nil {
		return nil, empty, err
	}
	if receipt == nil || receipt.Admission.CreatorUID != o.jobs.creator {
		return nil, empty, workloadfederation.ErrApprovalDenied
	}
	run := receipt.Run
	target, err := o.jobs.targets.ReadJobTarget(ctx, run.Key.Address)
	if err != nil {
		return nil, empty, err
	}
	selection, err := currentWorkloadPreparationSelection(target, o.cluster, o.profile.VaultAudience)
	if err != nil {
		return nil, empty, err
	}
	approved, err := o.jobs.readPlan(ctx, run)
	if err != nil {
		return nil, empty, err
	}
	run.JobUID = ""
	if approved == nil || approved.Run != run || approved.ImageDigest != receipt.ImageDigest || approved.ManifestDigest != receipt.ManifestDigest ||
		approved.Profile == nil || approved.Profile.DirectDelivery == nil || approved.Profile.ServiceAccountUID != q.ServiceAccountUID ||
		approved.Profile.ProfileID != query.ProfileID || approved.Profile.ProfileDigest != o.profile.Digest ||
		approved.Profile.LaunchPlanDigest != query.LaunchPlanDigest || approved.Profile.DirectDelivery.MaterialDigest != query.MaterialDigest {
		return nil, empty, workloadfederation.ErrApprovalDenied
	}
	return &nativeJobRead{nativeWorkloadObservation: o, receipt: *receipt, plan: approved}, selection, nil
}

func (o *nativeJobObservation) readPlan(ctx context.Context, run jobledger.ActiveRunQuery) (*jobplatform.ProtectedJobDelivery, error) {
	client, err := jobplatform.NewProtectedJobDeliveryClient(jobplatform.ProtectedJobDeliveryClientConfig{
		Owner: o.plans, Scope: run.Gate.Scope, ControllerID: run.Gate.ControllerID, ComponentID: run.Key.ComponentID,
	})
	if err != nil {
		return nil, err
	}
	defer client.Close()
	return client.ReadCurrentJobDelivery(ctx)
}

func (r *nativeJobRead) confirmPod(ctx context.Context, query kubeobserve.PodProvenanceQuery,
	launch *deploymentrender.ApprovedJobLaunch,
) (bool, error) {
	run, pod := r.receipt.Run, r.receipt.Query
	if query.Name != pod.PodName || string(query.UID) != pod.PodUID || query.FinalCreateDigest != r.receipt.Admission.ShapeDigest ||
		query.Owner.Name != run.Slot.Name || string(query.Owner.UID) != run.JobUID {
		return false, workloadfederation.ErrApprovalDenied
	}
	approval, err := launch.PodObservationApproval()
	if err != nil {
		return false, err
	}
	return r.workloadFacts.persistedPod(ctx, workloadPodRequest{Target: run.Gate.Scope.TargetID, Address: run.Key.Address,
		NamespaceUID: pod.NamespaceUID, ServiceAccountUID: pod.ServiceAccountUID, Approval: approval}, query)
}

func (r *nativeJobRead) observer(identity workloadPreparationSelection) (*workloadfederation.JobApprovalObserver, error) {
	run, pod, render := r.receipt.Run, r.receipt.Query, r.config.Render
	labels := map[string]string{assignmentWorkloadEnvironmentLabel: run.Key.Address.EnvironmentID}
	cfg := workloadfederation.JobApprovalObserverConfig{
		Scope: run.Gate.Scope, ControllerID: run.Gate.ControllerID, ComponentID: run.Key.ComponentID, ClusterID: r.cluster,
		ProfileID: r.profile.ID, ProfileDigest: r.profile.Digest, ServiceAccountID: identity.serviceAccountID,
		ServiceAccountUID: pod.ServiceAccountUID, ClientID: identity.clientID, FederationTokenAudience: r.issuer,
		VaultAudience: r.profile.VaultAudience, Vault: r.endpoint, AuditWebhook: kubeobserve.NativeJobPodWebhookName,
		Plans: r, ActiveJobs: r, Projection: r, LiveTargets: r, Material: r.verifyMaterial, NativeAdmission: r.readAdmission,
		Kubernetes: r.podIdentity(pod.Namespace, pod.NamespaceUID, labels),
		Runtime: deploymentrender.JobPodRuntime{CarrierImage: render.CarrierImage, RuntimeClassName: render.RuntimeClassName,
			PodCreator: kubeobserve.NativeJobPodCreator, PodCreatorUID: r.jobs.creator, Labels: labels,
			RunAsUser: int64(render.RunAsUser), RunAsGroup: int64(render.RunAsGroup)},
	}
	if r.workloadFacts == nil {
		return nil, errors.New("native Job approval requires controller observations")
	}
	cfg.ConfirmRegisteredPod = r.confirmPod
	return workloadfederation.NewJobApprovalObserver(cfg)
}

func (r *nativeJobRead) ReadCurrentJobDelivery(ctx context.Context) (*jobplatform.ProtectedJobDelivery, error) {
	current, err := r.jobs.readPlan(ctx, r.receipt.Run)
	if err != nil || ctx.Err() != nil {
		return nil, errors.Join(err, ctx.Err())
	}
	if !reflect.DeepEqual(current, r.plan) {
		return nil, workloadfederation.ErrApprovalDenied
	}
	return current, nil
}

func (r *nativeJobRead) GetTarget(ctx context.Context, environment string) (*ioriv1.ControllerTarget, error) {
	address := r.receipt.Run.Key.Address
	if environment != address.EnvironmentID {
		return nil, jobledger.ErrDenied
	}
	return r.jobs.targets.ReadJobTarget(ctx, address)
}

func (r *nativeJobRead) ObserveActiveRun(ctx context.Context, q jobledger.ActiveRunQuery) error {
	if q != r.receipt.Run {
		return jobledger.ErrDenied
	}
	current, err := r.jobs.ReadAdmittedPod(ctx, r.receipt.Query)
	if err != nil {
		return err
	}
	if current == nil || *current != r.receipt {
		return jobledger.ErrStale
	}
	return nil
}

func (r *nativeJobRead) readAdmission(ctx context.Context, q workloadfederation.ApprovalQuery,
	run jobledger.ActiveRunQuery,
) (*jobledger.NativeJobPodReceipt, error) {
	if run != r.plan.Run || q.PodName != r.receipt.Query.PodName || q.PodUID != r.receipt.Query.PodUID {
		return nil, nil
	}
	current, err := r.jobs.ReadAdmittedPod(ctx, r.receipt.Query)
	if err != nil || current == nil || *current != r.receipt {
		return nil, err
	}
	return current, nil
}

func (r *nativeJobRead) verifyMaterial(ctx context.Context, plan *effectreadback.WorkloadPlan) (bool, error) {
	pod := r.receipt.Query
	identity := kubeobserve.ProfileIdentityQuery{ClusterID: r.cluster, AccountID: pod.Namespace, ApplicationID: pod.ServiceAccount,
		NamespaceUID: kubeobserve.UID(pod.NamespaceUID), ServiceAccountUID: kubeobserve.UID(pod.ServiceAccountUID)}
	if plan == nil || plan.DirectDelivery == nil || !reflect.DeepEqual(plan, r.plan.Profile) ||
		plan.DirectDelivery.ConfigMap == "" || plan.DirectDelivery.ConfigMap != workloaddelivery.MaterialConfigMapName(plan.DirectDelivery.MaterialDigest) {
		return false, nil
	}
	source := r.jobs.facts.reader()
	if source == nil {
		return false, workloadfederation.ErrApprovalUnavailable
	}
	return source.material(ctx, identity, plan.DirectDelivery.MaterialDigest)
}

func (r *nativeJobRead) ReadWorkloadProjection(ctx context.Context, q workloadfederation.WorkloadProjectionQuery) (*workloadfederation.WorkloadProjection, error) {
	plan, run := r.plan.Profile, r.receipt.Run
	if q.Vault != r.endpoint || q.FenceTargetID != run.Gate.Scope.TargetID || q.Job.UID != run.JobUID || q.Job.Name != run.Slot.Name ||
		q.Job.RunKey != run.Key.RunKey || q.Job.ChangeDigest != run.ChangeDigest || q.Job.DefinitionDigest != run.DefinitionDigest ||
		q.Job.OwnerID != run.Gate.Scope.OwnerID || q.Job.TargetID != run.Gate.Scope.TargetID || q.Job.ControllerID != run.Gate.ControllerID ||
		q.Scope.AccountID != run.Key.Address.AccountID || q.Scope.ProjectID != run.Key.Address.ProjectID ||
		q.Scope.ApplicationID != run.Key.Address.ApplicationID || q.Scope.EnvironmentID != run.Key.Address.EnvironmentID ||
		q.Scope.ComponentID != run.Key.ComponentID || q.ACLDigest != plan.ACLDigest || q.MaterialDigest != plan.DirectDelivery.MaterialDigest ||
		q.ProtectedTargetsDigest != run.Gate.Pair.TargetsDigest {
		return nil, nil
	}
	checked, err := r.jobs.policy.ReadAppliedEvidence(ctx, plan)
	if err != nil || checked.ScopedDigest != plan.ACLDigest {
		return nil, err
	}
	actual := vaultgrant.AppliedProjection{Revision: strconv.FormatInt(checked.Applied.Number, 10), Digest: checked.Applied.Digest}
	return &workloadfederation.WorkloadProjection{Query: q, Expected: actual, Applied: actual}, nil
}

func newNativeJobDeliveryToken(admission access.KanameConfig, tokenConfig workloadfederation.TokenConfig,
	identity workloadPreparationSelection,
) (*workloadfederation.TokenClient, func(), error) {
	admission.ServiceAccountClients = map[string]string{identity.clientID: identity.serviceAccountID}
	authority, err := access.NewDirectKaname(admission)
	if err != nil {
		return nil, nil, err
	}
	token, err := workloadfederation.NewTokenClient(tokenConfig, authority)
	return token, func() { _ = authority.Close() }, err
}
