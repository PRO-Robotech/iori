// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ActiveLaunchReader resolves the current sealed plan independently of any
// Pod request. workloadobservation.VerifiedLaunchAuthority supplies this using
// the installed GetTarget, approved plan, and verified workload profile readers.
// It invokes the callback at most once and waits for it before returning.
type ActiveLaunchReader interface {
	ObserveActiveLaunch(context.Context, workloadfence.Key, string, string,
		func(context.Context, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan) error) error
}

// ActiveTargetReader reads the current Iori controller target through the
// installation's authenticated read-only client.
type ActiveTargetReader interface {
	GetTarget(context.Context, string) (*ioriv1.ControllerTarget, error)
}

// PodCreateAuditReader reads Kubernetes Metadata CREATE evidence from the
// authenticated kube-apiserver audit sink of this reader's cluster. The
// returned bytes are request-local. A Pod or controller report is not a sink.
type PodCreateAuditReader interface {
	ReadPodCreateAudit(context.Context, kubeobserve.UID) ([]byte, error)
}

// WorkloadProjectionQuery identifies the exact approved workload ACL. It is
// derived by installation code and contains no request-asserted ACL data.
type WorkloadProjectionQuery struct {
	Scope                                    workloaddelivery.Scope
	Vault                                    vaultkv.Endpoint
	FenceTargetID, ProtectedTargetsDigest    string
	FenceInventoryDigest                     string
	MaterialDigest, ACLDigest, VaultAudience string
	ServiceAccountID, ClientID               string
}

// WorkloadProjection joins the owner's sealed expectation and current native
// applied projection, both for Query. ACLDigest identifies the workload's ACL
// contents while the projection pair identifies the installed ACL revision.
type WorkloadProjection struct {
	Query             WorkloadProjectionQuery
	Expected, Applied vaultgrant.AppliedProjection
}

// WorkloadProjectionReader uses the installed ACL owner's authenticated,
// read-only channel to fetch fresh evidence. It returns nil for an
// authoritatively missing projection and an error when the read is uncertain.
// The actor and credential for later Vault effects are not input to this read.
type WorkloadProjectionReader interface {
	ReadWorkloadProjection(context.Context, WorkloadProjectionQuery) (*WorkloadProjection, error)
}

// ApprovalObserverConfig pins one installed Deployment slot. Authority,
// Targets, Fence, Projection and Audit must all be installed trusted readers.
// Kubernetes pins the same API and namespace for both the LIST and point reads.
type ApprovalObserverConfig struct {
	Key                        workloadfence.Key
	ClusterID, ComponentID     string
	ServiceAccountID, ClientID string
	FederationTokenAudience    string // Exact Kaname OAuth issuer used by this installation.
	Vault                      vaultkv.Endpoint
	Kubernetes                 kubeobserve.PodProvenanceConfig
	Renderer                   *deploymentrender.Renderer
	Authority                  ActiveLaunchReader
	Targets                    ActiveTargetReader
	Fence                      effectreadback.WorkloadFenceReader
	Projection                 WorkloadProjectionReader
	Audit                      PodCreateAuditReader
	AuditWebhook, PodCreator   string
}

// DeliveryApproval includes the exact authoritative plan bindings for the
// broker and protected route. Approval remains a comparable identity value.
// Bindings is a fresh request-local slice, including for an empty plan.
type DeliveryApproval struct {
	Approval
	Bindings []workloaddelivery.Binding
}

// ApprovalObserver joins current placement, ACL and pre-start Pod evidence.
// All returned approvals are computed afresh, without a readiness dependency.
type ApprovalObserver struct {
	cfg        ApprovalObserverConfig
	list       *kubeobserve.Reader
	pods       *kubeobserve.PodProvenanceReader
	selector   *kubeobserve.MetadataPodCreateSelector
	deployment kubeobserve.DeploymentProvenancePin
}

func NewApprovalObserver(cfg ApprovalObserverConfig) (*ApprovalObserver, error) {
	key, kube := cfg.Key, cfg.Kubernetes
	address := key.Address
	if !jwsv1.ValidID(key.InstallationID) || !jwsv1.ValidID(key.OwnerID) || !jwsv1.ValidID(key.TargetID) ||
		!jwsv1.ValidID(cfg.ClusterID) || !reviewLabel.MatchString(cfg.ComponentID) ||
		!jwsv1.ValidID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) ||
		!jwsv1.ValidID(cfg.ServiceAccountID) || !jwsv1.ValidID(cfg.ClientID) || !validReviewIssuer(cfg.FederationTokenAudience) ||
		cfg.Vault.AuthMode != vaultkv.AuthProtectedOAuth || cfg.Vault.Validate() != nil ||
		kube.Namespace != address.AccountID || !jwsv1.ValidJTI(string(kube.NamespaceUID)) || kube.Deployment == nil ||
		kube.Deployment.ServiceAccountName != address.ApplicationID || !jwsv1.ValidJTI(string(kube.Deployment.ServiceAccountUID)) ||
		!jwsv1.ValidJTI(string(kube.Deployment.UID)) || cfg.Renderer == nil ||
		!installedApprovalReaders(cfg.Authority, cfg.Targets, cfg.Fence, cfg.Projection, cfg.Audit) {
		return nil, ErrApprovalUnavailable
	}
	list, err := kubeobserve.New(kube.Config)
	if err != nil {
		return nil, ErrApprovalUnavailable
	}
	pods, err := kubeobserve.NewPodProvenanceReader(kube)
	if err != nil {
		return nil, ErrApprovalUnavailable
	}
	selector, err := kubeobserve.NewMetadataPodCreateSelector(cfg.AuditWebhook, address.AccountID, cfg.PodCreator)
	if err != nil {
		return nil, ErrApprovalUnavailable
	}
	return &ApprovalObserver{cfg: cfg, list: list, pods: pods, selector: selector, deployment: *kube.Deployment}, nil
}

func installedApprovalReaders(readers ...any) bool {
	for _, reader := range readers {
		switch v := reflect.ValueOf(reader); v.Kind() {
		case reflect.Invalid:
			return false
		case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
			if v.IsNil() {
				return false
			}
		}
	}
	return true
}

// ObserveApproval is the Broker's ObserveApproval method value.
func (o *ApprovalObserver) ObserveApproval(ctx context.Context, query ApprovalQuery) (*Approval, error) {
	delivery, err := o.ObserveDelivery(ctx, query)
	if err != nil || delivery == nil {
		return nil, err
	}
	return &delivery.Approval, nil
}

// ObserveDelivery accepts a locator and independently verifies the active
// scoped plan, exact applied ACL, authentic Pod birth and native owner chain.
func (o *ApprovalObserver) ObserveDelivery(ctx context.Context, query ApprovalQuery) (*DeliveryApproval, error) {
	if o == nil || o.pods == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	if !validReviewDNS(query.PodName) || !jwsv1.ValidJTI(query.PodUID) || !jwsv1.ValidID(query.ProfileID) ||
		!workloaddelivery.ValidMaterialDigest(query.LaunchPlanDigest) || !workloaddelivery.ValidMaterialDigest(query.MaterialDigest) {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var result *DeliveryApproval
	var targetPin observedApprovalTarget
	// Resolve the current profile with an empty hint. The Pod's profile ID
	// only becomes a comparison after the installed owner selects its plan.
	err := o.cfg.Authority.ObserveActiveLaunch(ctx, o.cfg.Key, o.cfg.ComponentID, "",
		func(ctx context.Context, target *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) error {
			var err error
			var ok bool
			targetPin, ok = currentApprovalTarget(target, o.cfg.Key)
			if !ok {
				return nil
			}
			result, err = o.observeLaunch(ctx, query, targetPin.scope, target, plan)
			return err
		})
	if err != nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	if result == nil {
		return nil, nil
	}
	current, err := o.cfg.Targets.GetTarget(ctx, o.cfg.Key.Address.EnvironmentID)
	if err != nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	if seen, ok := currentApprovalTarget(current, o.cfg.Key); !ok || seen != targetPin {
		return nil, nil
	}
	return result, nil
}

func (o *ApprovalObserver) observeLaunch(ctx context.Context, query ApprovalQuery, active statusevidence.Scope, target *ioriv1.ControllerTarget,
	plan *effectreadback.WorkloadPlan,
) (*DeliveryApproval, error) {
	cfg, key := o.cfg, o.cfg.Key
	wantTarget := store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}
	if plan == nil || plan.Scope != active || plan.Target != wantTarget || plan.ComponentID != cfg.ComponentID ||
		plan.ClusterID != cfg.ClusterID || plan.NamespaceUID != string(cfg.Kubernetes.NamespaceUID) ||
		plan.ServiceAccountUID != string(o.deployment.ServiceAccountUID) || plan.ProfileID != query.ProfileID ||
		plan.LaunchPlanDigest != query.LaunchPlanDigest || !workloaddelivery.ValidMaterialDigest(plan.ACLDigest) ||
		plan.DirectDelivery == nil || plan.DirectDelivery.MaterialDigest != query.MaterialDigest ||
		plan.DirectDelivery.FederationTokenAudience != cfg.FederationTokenAudience {
		return nil, nil
	}
	address := key.Address
	scope := workloaddelivery.Scope{
		InstallationID: key.InstallationID, ClusterID: cfg.ClusterID, AccountID: address.AccountID,
		ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
		ComponentID: cfg.ComponentID, NamespaceUID: plan.NamespaceUID, ServiceAccountUID: plan.ServiceAccountUID,
		ProfileID: plan.ProfileID, ProfileDigest: plan.ProfileDigest, LaunchPlanDigest: plan.LaunchPlanDigest,
		VaultNamespace: cfg.Vault.Namespace, AssignmentGeneration: strconv.FormatInt(plan.Scope.AssignmentGeneration, 10),
		Revision: strconv.FormatInt(plan.Scope.SpecRevision, 10),
	}
	if !scope.Valid() {
		return nil, nil
	}
	approved, err := cfg.Renderer.RenderApprovedLaunch(ctx, key, target, plan)
	if errors.Is(err, workloadfence.ErrDenied) {
		return nil, nil
	}
	if err != nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	if !o.list.Matches(address.AccountID, approved.SelectorLabels()) ||
		!approved.IsDeployment(o.deployment.Name, string(o.deployment.UID)) {
		return nil, ErrApprovalUnavailable
	}
	bindings, ok := deliveryBindings(plan)
	if !ok {
		return nil, nil
	}
	fenceQuery := effectreadback.WorkloadFenceQuery{InstallationID: key.InstallationID, Scope: plan.Scope, Target: wantTarget}
	before, err := cfg.Fence.ReadWorkloadFence(ctx, fenceQuery)
	if err != nil || !validApprovalFence(before) {
		return nil, ErrApprovalUnavailable
	}
	projectionQuery := WorkloadProjectionQuery{Scope: scope, Vault: cfg.Vault, FenceTargetID: key.TargetID, ProtectedTargetsDigest: plan.Scope.ProtectedTargetsDigest,
		FenceInventoryDigest: before.InventoryDigest, MaterialDigest: plan.DirectDelivery.MaterialDigest, ACLDigest: plan.ACLDigest,
		VaultAudience: plan.VaultAudience, ServiceAccountID: cfg.ServiceAccountID, ClientID: cfg.ClientID}
	projection, err := o.readProjection(ctx, projectionQuery)
	if err != nil || !projection.Valid() {
		return nil, err
	}
	birth, err := o.observePod(ctx, query, approved)
	if err != nil || birth == nil {
		return nil, err
	}
	current, err := o.readProjection(ctx, projectionQuery)
	if err != nil || current != projection {
		return nil, err
	}
	after, err := cfg.Fence.ReadWorkloadFence(ctx, fenceQuery)
	if err != nil || ctx.Err() != nil || !validApprovalFence(after) {
		return nil, ErrApprovalUnavailable
	}
	if before.InventoryDigest != after.InventoryDigest {
		return nil, nil
	}
	return &DeliveryApproval{Approval: Approval{
		Query: query, Scope: scope, AuditID: birth.AuditID, PodOwnerUID: string(birth.Controller.UID),
		RootControllerUID: string(birth.Deployment.UID), FenceTargetID: key.TargetID,
		ProtectedTargetsDigest: plan.Scope.ProtectedTargetsDigest, FenceInventoryDigest: before.InventoryDigest,
		ACLDigest: plan.ACLDigest, Projection: projection, ProfileTokenAudience: plan.DirectDelivery.SubjectTokenAudience,
		VaultAudience: plan.VaultAudience, ServiceAccountID: cfg.ServiceAccountID, ClientID: cfg.ClientID,
	}, Bindings: bindings}, nil
}

func (o *ApprovalObserver) observePod(ctx context.Context, query ApprovalQuery, approved *deploymentrender.ApprovedLaunch,
) (*kubeobserve.AdmittedPodProvenance, error) {
	population, err := o.list.List(ctx)
	if err != nil {
		return nil, ErrApprovalUnavailable
	}
	uid := kubeobserve.UID(query.PodUID)
	index := slices.IndexFunc(population.Pods, func(p kubeobserve.Pod) bool { return p.Name == query.PodName && p.UID == uid })
	if index < 0 {
		return nil, nil
	}
	pod := population.Pods[index]
	if pod.DeletionTimestamp != nil || pod.ServiceAccountName != o.deployment.ServiceAccountName {
		return nil, nil
	}
	index = slices.IndexFunc(pod.OwnerReferences, func(owner kubeobserve.OwnerReference) bool { return owner.Controller })
	if index < 0 {
		return nil, nil
	}
	owner := pod.OwnerReferences[index]
	if owner.APIVersion != "apps/v1" || owner.Kind != "ReplicaSet" || !validReviewDNS(owner.Name) || !jwsv1.ValidJTI(string(owner.UID)) {
		return nil, nil
	}
	event, err := o.cfg.Audit.ReadPodCreateAudit(ctx, uid)
	defer clear(event)
	if err != nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	if len(event) == 0 {
		return nil, nil
	}
	matched, err := o.selector.Matches(event, uid)
	if err != nil {
		return nil, ErrApprovalUnavailable
	}
	if !matched {
		return nil, nil
	}
	birth, err := o.pods.VerifyAdmittedLaunch(ctx, kubeobserve.PodCreateAuditQuery{
		WebhookName: o.cfg.AuditWebhook, Creator: o.cfg.PodCreator,
		PodProvenanceQuery: kubeobserve.PodProvenanceQuery{Name: query.PodName, UID: uid, Owner: owner,
			ServiceAccountName: o.deployment.ServiceAccountName, ServiceAccountUID: o.deployment.ServiceAccountUID},
	}, event, approved.VerifyPod)
	if errors.Is(err, kubeobserve.ErrPodProvenanceMismatch) || errors.Is(err, kubeobserve.ErrPodShapeMismatch) ||
		errors.Is(err, kubeobserve.ErrInvalidPodCreateAudit) {
		return nil, nil
	}
	if err != nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	if birth.Pod.Namespace != o.cfg.Key.Address.AccountID || birth.NamespaceUID != o.cfg.Kubernetes.NamespaceUID ||
		birth.ServiceAccountUID != o.deployment.ServiceAccountUID || !approved.IsDeployment(birth.Deployment.Name, string(birth.Deployment.UID)) ||
		!jwsv1.ValidJTI(birth.AuditID) || !workloaddelivery.ValidMaterialDigest(birth.TemplateDigest) {
		return nil, nil
	}
	return &birth, nil
}

func (o *ApprovalObserver) readProjection(ctx context.Context, query WorkloadProjectionQuery) (vaultgrant.AppliedProjection, error) {
	projection, err := o.cfg.Projection.ReadWorkloadProjection(ctx, query)
	if err != nil || ctx.Err() != nil {
		return vaultgrant.AppliedProjection{}, ErrApprovalUnavailable
	}
	if projection == nil || projection.Query != query || !projection.Applied.Valid() || projection.Expected != projection.Applied {
		return vaultgrant.AppliedProjection{}, nil
	}
	return projection.Applied, nil
}

type observedApprovalTarget struct {
	scope         statusevidence.Scope
	specDigest    string
	normalization int64
}

func currentApprovalTarget(target *ioriv1.ControllerTarget, key workloadfence.Key) (observedApprovalTarget, bool) {
	summary, current := target.GetTarget(), target.GetCurrent()
	address := summary.GetAddress()
	if target.GetPlanState() != "usable" || summary.GetMode() != "active" || summary.GetGeneration() <= 0 ||
		summary.GetRevision() <= 0 || summary.GetRevision() != current.GetRevision() ||
		address.GetAccountId() != key.Address.AccountID || address.GetProjectId() != key.Address.ProjectID ||
		address.GetApplicationId() != key.Address.ApplicationID || address.GetEnvironmentId() != key.Address.EnvironmentID {
		return observedApprovalTarget{}, false
	}
	protected := make([]store.FenceTarget, 0, len(target.GetProtectedTargets()))
	for _, item := range target.GetProtectedTargets() {
		protected = append(protected, store.FenceTarget{Kind: item.GetKind(), TargetID: item.GetTargetId()})
	}
	targets, digest, ok := store.CanonicalFenceTargets(protected)
	if !ok || digest != target.GetProtectedTargetsDigest() || !slices.Contains(targets, store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}) {
		return observedApprovalTarget{}, false
	}
	return observedApprovalTarget{scope: statusevidence.Scope{Address: key.Address, AssignmentGeneration: summary.GetGeneration(),
		SpecRevision: summary.GetRevision(), ProtectedTargetsDigest: digest}, specDigest: current.GetSpecDigest(),
		normalization: current.GetNormalizationVersion()}, true
}

func validApprovalFence(fence effectreadback.WorkloadFenceObservation) bool {
	return jwsv1.ValidID(fence.SnapshotID) && workloaddelivery.ValidMaterialDigest(fence.InventoryDigest) &&
		!fence.MeasuredAt.IsZero() && !fence.ReadAt.Before(fence.MeasuredAt)
}

func deliveryBindings(plan *effectreadback.WorkloadPlan) ([]workloaddelivery.Binding, bool) {
	if len(plan.Bindings) != len(plan.Render) || plan.Render == nil || plan.Bindings == nil {
		return nil, false
	}
	kinds := make(map[string]string, len(plan.Bindings))
	for _, binding := range plan.Bindings {
		kinds[binding.Slot] = binding.Kind
	}
	bindings := make([]workloaddelivery.Binding, 0, len(plan.Render))
	for _, entry := range plan.Render {
		binding := workloaddelivery.Binding{
			Reference: workloaddelivery.Reference{Path: entry.VaultDataPath, Version: strconv.FormatInt(int64(entry.VaultKVVersion), 10)},
			Kind:      kinds[entry.Slot], Key: entry.Key, FileName: entry.FileName,
		}
		if !workloaddelivery.ValidBinding(binding) {
			return nil, false
		}
		delete(kinds, entry.Slot)
		bindings = append(bindings, binding)
	}
	return bindings, len(kinds) == 0
}
