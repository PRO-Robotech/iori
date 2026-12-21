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

	"github.com/PRO-Robotech/corelib/ids"
	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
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
	Job                                      workloadgrant.JobProvenance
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

// ApprovalObserverConfig pins one installed Deployment slot and its trusted
// readers. Set either PodWitness or the Metadata CREATE audit source and its
// AuditWebhook and PodCreator. Kubernetes pins the native identity reads.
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
	PodWitness                 *DeploymentPodWitnessConfig
}

// DeliveryApproval includes the exact authoritative plan bindings for the
// broker and protected route. Approval remains a comparable identity value.
// Bindings is a fresh request-local slice, including for an empty plan.
type DeliveryApproval struct {
	Approval
	Bindings            []workloaddelivery.Binding
	jobMigration        JobMigrationWitness
	enrollmentExpiresAt time.Time
}

// ApprovalObserver joins current placement, ACL and pre-start Pod evidence.
// All returned approvals are computed afresh, without a readiness dependency.
type ApprovalObserver struct {
	cfg  ApprovalObserverConfig
	pods *DeploymentPodObserver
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
		!installedApprovalReaders(cfg.Authority, cfg.Targets, cfg.Fence, cfg.Projection) {
		return nil, ErrApprovalUnavailable
	}
	var pods *DeploymentPodObserver
	var err error
	if cfg.PodWitness == nil {
		pods, err = NewDeploymentPodObserver(kube, cfg.Audit, cfg.AuditWebhook, cfg.PodCreator)
	} else {
		if cfg.Audit != nil || cfg.AuditWebhook != "" || cfg.PodCreator != "" {
			return nil, ErrApprovalUnavailable
		}
		pods, err = newDeploymentPodWitnessObserver(kube, *cfg.PodWitness)
	}
	if err != nil {
		return nil, err
	}
	return &ApprovalObserver{cfg: cfg, pods: pods}, nil
}

// CloseIdleConnections releases the request-local Kubernetes connections.
func (o *ApprovalObserver) CloseIdleConnections() {
	if o != nil && o.pods != nil && o.pods.pods != nil {
		o.pods.pods.CloseIdleConnections()
	}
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

// ObserveDelivery accepts a locator and independently verifies the active
// scoped plan, exact applied ACL, authentic Pod birth and native owner chain.
func (o *ApprovalObserver) ObserveDelivery(ctx context.Context, query ApprovalQuery) (*DeliveryApproval, error) {
	return o.observeDelivery(ctx, query, "")
}

func (o *ApprovalObserver) observeDelivery(ctx context.Context, query ApprovalQuery, enrollmentAudience string) (*DeliveryApproval, error) {
	if o == nil || o.pods == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	if !validReviewDNS(query.PodName) || !jwsv1.ValidJTI(query.PodUID) || !jwsv1.ValidID(query.ProfileID) ||
		!workloaddelivery.ValidMaterialDigest(query.LaunchPlanDigest) || !workloaddelivery.ValidMaterialDigest(query.MaterialDigest) {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, workloaddelivery.MaxPrepareDuration)
	defer cancel()
	var result *DeliveryApproval
	var targetPin observedApprovalTarget
	var enrollmentExpiresAt time.Time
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
			if enrollmentAudience != "" {
				enrollmentExpiresAt = o.enrollmentExpiry(target, enrollmentAudience)
				if !time.Now().Before(enrollmentExpiresAt) {
					return nil
				}
			}
			result, err = o.observeLaunch(ctx, query, targetPin.scope, target, plan)
			return err
		})
	if err != nil || ctx.Err() != nil {
		recordPrepareFailure(ctx, prepareStageLaunchAuthority)
		return nil, ErrApprovalUnavailable
	}
	if result == nil {
		return nil, nil
	}
	current, err := o.cfg.Targets.GetTarget(ctx, o.cfg.Key.Address.EnvironmentID)
	if err != nil || ctx.Err() != nil {
		recordPrepareFailure(ctx, prepareStageClosingTarget)
		return nil, ErrApprovalUnavailable
	}
	if seen, ok := currentApprovalTarget(current, o.cfg.Key); !ok || seen != targetPin {
		recordPrepareFailure(ctx, prepareStageClosingTarget)
		return nil, nil
	}
	if enrollmentAudience != "" && (o.enrollmentExpiry(current, enrollmentAudience) != enrollmentExpiresAt ||
		!time.Now().Before(enrollmentExpiresAt)) {
		recordPrepareFailure(ctx, prepareStageClosingTarget)
		return nil, nil
	}
	result.enrollmentExpiresAt = enrollmentExpiresAt
	return result, nil
}

func (o *ApprovalObserver) enrollmentExpiry(target *ioriv1.ControllerTarget, audience string) time.Time {
	return liveEnrollmentExpiry(target, o.cfg.ClusterID, audience, o.cfg.ServiceAccountID, o.cfg.ClientID)
}

func liveEnrollmentExpiry(target *ioriv1.ControllerTarget, cluster, audience, serviceAccount, client string) time.Time {
	identity := target.GetLiveWorkloadIdentity()
	expires := identity.GetExpiresAt()
	if identity == nil || len(identity.ProtoReflect().GetUnknown()) != 0 || expires == nil || expires.CheckValid() != nil ||
		identity.GetClusterId() != cluster || identity.GetAudience() != audience ||
		!ids.IsValid(identity.GetServiceAccountId(), "sva") || identity.GetServiceAccountId() != serviceAccount ||
		!ids.IsValid(identity.GetClientId(), "soc") || identity.GetClientId() != client {
		return time.Time{}
	}
	return expires.AsTime()
}

func (o *ApprovalObserver) observeLaunch(ctx context.Context, query ApprovalQuery, active statusevidence.Scope, target *ioriv1.ControllerTarget,
	plan *effectreadback.WorkloadPlan,
) (*DeliveryApproval, error) {
	cfg, key := o.cfg, o.cfg.Key
	wantTarget := store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}
	if plan == nil || plan.Scope != active || plan.Target != wantTarget || plan.ComponentID != cfg.ComponentID ||
		plan.ClusterID != cfg.ClusterID || plan.NamespaceUID != string(cfg.Kubernetes.NamespaceUID) ||
		plan.ServiceAccountUID != string(o.pods.deployment.ServiceAccountUID) || plan.ProfileID != query.ProfileID ||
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
	fenceQuery := effectreadback.WorkloadFenceQuery{InstallationID: key.InstallationID, Scope: plan.Scope, Target: wantTarget}
	var approved *deploymentrender.ApprovedLaunch
	var before effectreadback.WorkloadFenceObservation
	var fenceErr error
	opening, reading := errgroup.WithContext(ctx)
	opening.Go(func() error {
		launch, err := cfg.Renderer.RenderApprovedLaunch(reading, key, target, plan)
		if err != nil {
			return err
		}
		if !o.pods.MatchesLaunch(launch) {
			return ErrApprovalUnavailable
		}
		approved = launch
		return nil
	})
	opening.Go(func() error {
		before, fenceErr = cfg.Fence.ReadWorkloadFence(reading, fenceQuery)
		// The renderer determines whether the requested launch is denied.
		return nil
	})
	openingErr := opening.Wait()
	if errors.Is(openingErr, workloadfence.ErrDenied) {
		return nil, nil
	}
	if openingErr != nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	bindings, ok := plan.DeliveryBindings()
	if !ok {
		return nil, nil
	}
	if fenceErr != nil || !validApprovalFence(before) {
		return nil, ErrApprovalUnavailable
	}
	projectionQuery := WorkloadProjectionQuery{Scope: scope, Vault: cfg.Vault, FenceTargetID: key.TargetID, ProtectedTargetsDigest: plan.Scope.ProtectedTargetsDigest,
		FenceInventoryDigest: before.InventoryDigest, MaterialDigest: plan.DirectDelivery.MaterialDigest, ACLDigest: plan.ACLDigest,
		VaultAudience: plan.VaultAudience, ServiceAccountID: cfg.ServiceAccountID, ClientID: cfg.ClientID}
	var projection vaultgrant.AppliedProjection
	readOpeningProjection := func(ctx context.Context) error {
		var err error
		projection, err = readProjection(ctx, cfg.Projection, projectionQuery)
		if err != nil {
			recordPrepareFailure(ctx, prepareStageOpeningProjection)
		}
		return err
	}
	var witness *launchadmission.DeploymentPodWitness
	if o.pods.witness != nil {
		// The immutable CREATE receipt and the opening ACL are independent.
		// Join both reads before any live Kubernetes provenance reads.
		checks, checking := errgroup.WithContext(ctx)
		checks.Go(func() error { return readOpeningProjection(checking) })
		checks.Go(func() error {
			var err error
			witness, err = o.pods.readWitness(checking, query, approved, projectionQuery)
			if err != nil {
				recordPrepareFailure(checking, prepareStagePod)
			}
			return err
		})
		if err := checks.Wait(); err != nil {
			return nil, err
		}
	} else if err := readOpeningProjection(ctx); err != nil {
		return nil, err
	}
	if !projection.Valid() {
		return nil, nil
	}
	birth, err := o.pods.observeForDelivery(ctx, query, approved, witness)
	if err != nil || birth == nil {
		recordPrepareFailure(ctx, prepareStagePod)
		return nil, err
	}
	current, err := readProjection(ctx, cfg.Projection, projectionQuery)
	if err != nil || current != projection {
		recordPrepareFailure(ctx, prepareStageClosingProjection)
		return nil, err
	}
	after, err := cfg.Fence.ReadWorkloadFence(ctx, fenceQuery)
	if err != nil || ctx.Err() != nil || !validApprovalFence(after) {
		recordPrepareFailure(ctx, prepareStageClosingFence)
		return nil, ErrApprovalUnavailable
	}
	if before.InventoryDigest != after.InventoryDigest {
		recordPrepareFailure(ctx, prepareStageClosingFence)
		return nil, nil
	}
	return &DeliveryApproval{Approval: Approval{
		Query: query, Scope: scope, AuditID: birth.correlationID, PodOwnerUID: birth.replicaSetUID,
		RootControllerUID: birth.deploymentUID, FenceTargetID: key.TargetID,
		ProtectedTargetsDigest: plan.Scope.ProtectedTargetsDigest, FenceInventoryDigest: before.InventoryDigest,
		ACLDigest: plan.ACLDigest, Projection: projection, ProfileTokenAudience: plan.DirectDelivery.SubjectTokenAudience,
		VaultAudience: plan.VaultAudience, ServiceAccountID: cfg.ServiceAccountID, ClientID: cfg.ClientID,
	}, Bindings: bindings}, nil
}

func readProjection(ctx context.Context, reader WorkloadProjectionReader, query WorkloadProjectionQuery) (vaultgrant.AppliedProjection, error) {
	projection, err := reader.ReadWorkloadProjection(ctx, query)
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
