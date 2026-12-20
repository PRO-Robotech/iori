// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"log/slog"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type assignmentDeploymentApproval struct {
	key                       workloadfence.Key
	target                    store.FenceTarget
	controller, home, cluster string
	component                 string
	readInitialSlot           func(ownercontrol.Scope, string, workloadfence.Pair) (kubeobserve.WorkloadCreationReceipt, error)
	effect                    workloadEffectConfiguration
	plans                     *loadedAssignmentLocalPlan
	targets                   workloadfederation.ActiveTargetReader
	images                    deploymentrender.ImageSource
	kubernetes                *kubeobserve.InstallationWorkloadFenceReader
	record                    func(context.Context, workloadplans.DeploymentPodAdmission) error
	journal                   interface {
		Read(context.Context, workloadfence.Key, string) (workloadfence.Snapshot, error)
	}
}

func (w *loadedAssignmentInstallationWorkload) openDirectDeploymentApproval(ctx context.Context, cfg assignmentControllerConfig,
	targets workloadfederation.ActiveTargetReader,
) error {
	budget := min(cfg.Timeout.Value(), 3*time.Second)
	database, err := w.embedded.effect.Database.Load()
	if err != nil {
		return err
	}
	effect := w.embedded.effect
	images, err := effect.Registry.open(budget, effect.registryMaterials...)
	if err != nil {
		return err
	}
	native, err := kubeobserve.NewInstallationWorkloadFenceReader(w.identity)
	if err != nil {
		images.Close()
		return err
	}
	startup, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	journal, err := workloadfence.OpenPostgresStore(startup, database, w.embedded.wal)
	if err != nil {
		native.CloseIdleConnections()
		images.Close()
		return err
	}
	local := w.embedded.local
	target := w.embedded.pin.Target
	lookup := &assignmentDeploymentApproval{
		key:    workloadfence.Key{InstallationID: cfg.InstallationID, OwnerID: target.TargetID, TargetID: target.TargetID},
		target: target, controller: cfg.Iori.ControllerID, home: cfg.Iori.AccountID, cluster: w.config.ClusterID,
		readInitialSlot: cfg.journalAccess().ReadInitialSlotReceipt, component: w.owner.WorkloadComponentID, effect: w.embedded.effect,
		plans: local, targets: targets, images: images, kubernetes: native, journal: journal,
		record: local.storage.RecordDeploymentPodAdmission,
	}
	local.preparation.deploymentApproval = lookup
	closePlan := local.close
	local.close = func() {
		native.CloseIdleConnections()
		images.Close()
		journal.Close()
		closePlan()
	}
	return nil
}

func (w *loadedAssignmentInstallationWorkload) deploymentApproval() *assignmentDeploymentApproval {
	if w == nil || w.embedded == nil {
		return nil
	}
	local := w.embedded.local
	if local == nil || local.preparation == nil {
		return nil
	}
	return local.preparation.deploymentApproval
}

func (w *loadedAssignmentInstallationWorkload) resolveDirectDeployment(ctx context.Context, query launchadmission.DirectDeploymentApprovalQuery,
) (_ *launchadmission.DirectApproval, err error) {
	started := time.Now()
	stage := "resolver_unavailable"
	defer func() {
		if err != nil {
			slog.Warn("direct Deployment approval failed", "stage", stage, "elapsed_ms", time.Since(started).Milliseconds())
		}
	}()
	lookup := w.deploymentApproval()
	if lookup == nil {
		return nil, workloadfence.ErrUnavailable
	}
	return lookup.resolve(ctx, query, &stage)
}

type directDeploymentSelection struct {
	plan       effectreadback.WorkloadProfileQuery
	native     kubeobserve.WorkloadCreationReceipt
	specDigest string
	enrollment workloadPreparationSelection
}

func (r *assignmentDeploymentApproval) acceptsDeploymentQuery(ctx context.Context, q launchadmission.DirectDeploymentApprovalQuery) bool {
	return ctx != nil && ctx.Err() == nil && jwsv1.ValidEnvironmentID(q.EnvironmentID) && q.Namespace != r.home &&
		q.ProfileID == r.plans.profile && q.ProfileDigest == r.plans.preparation.material.ProfileDigest
}

func (r *assignmentDeploymentApproval) readDeploymentTarget(ctx context.Context, q launchadmission.DirectDeploymentApprovalQuery) (*ioriv1.ControllerTarget, error) {
	if !r.acceptsDeploymentQuery(ctx, q) {
		return nil, workloadfence.ErrDenied
	}
	target, err := r.targets.GetTarget(ctx, q.EnvironmentID)
	if err != nil {
		return nil, workloadfence.ErrUnavailable
	}
	return target, nil
}

func (r *assignmentDeploymentApproval) selectDeployment(ctx context.Context, q launchadmission.DirectDeploymentApprovalQuery,
) (directDeploymentSelection, *ioriv1.ControllerTarget, error) {
	target, err := r.readDeploymentTarget(ctx, q)
	if err != nil {
		return directDeploymentSelection{}, nil, err
	}
	selected, err := r.selectDeploymentTarget(ctx, q, target)
	if err != nil {
		return directDeploymentSelection{}, nil, err
	}
	return selected, target, nil
}

// selectDeploymentTarget applies the same selection to a fresh target read
// either here or by the controller while bracketing a managed HTTPS check.
func (r *assignmentDeploymentApproval) selectDeploymentTarget(ctx context.Context, q launchadmission.DirectDeploymentApprovalQuery,
	target *ioriv1.ControllerTarget,
) (directDeploymentSelection, error) {
	var empty directDeploymentSelection
	if !r.acceptsDeploymentQuery(ctx, q) {
		return empty, workloadfence.ErrDenied
	}
	address := target.GetTarget().GetAddress()
	key := r.key
	key.Address = store.Address{AccountID: address.GetAccountId(), ProjectID: address.GetProjectId(),
		ApplicationID: address.GetApplicationId(), EnvironmentID: address.GetEnvironmentId()}
	if key.Address.AccountID != q.Namespace || key.Address.ApplicationID != q.ServiceAccount || key.Address.EnvironmentID != q.EnvironmentID {
		return empty, workloadfence.ErrDenied
	}
	scope, ok := currentPreparationScope(key, target)
	if !ok || strconv.FormatInt(scope.AssignmentGeneration, 10) != q.AssignmentGeneration || strconv.FormatInt(scope.SpecRevision, 10) != q.Revision {
		return empty, workloadfence.ErrStale
	}
	enrollment, err := currentWorkloadPreparationSelection(target, r.cluster, r.plans.preparation.material.VaultAudience)
	if err != nil {
		return empty, err
	}
	pair := workloadfence.Pair{Generation: scope.AssignmentGeneration, Revision: scope.SpecRevision, TargetsDigest: scope.ProtectedTargetsDigest}
	owner := ownercontrol.Scope{InstallationID: key.InstallationID, ControllerID: r.controller, Address: fenceproof.Address(key.Address), Target: r.target}
	if r.readInitialSlot == nil {
		return empty, workloadfence.ErrUnavailable
	}
	receipt, err := r.readInitialSlot(owner, r.component, pair)
	if err != nil || receipt.Object.ClusterID != r.cluster || receipt.Object.Name != q.EnvironmentID {
		return empty, workloadfence.ErrUnavailable
	}
	return directDeploymentSelection{
		plan: effectreadback.WorkloadProfileQuery{InstallationID: key.InstallationID, Scope: scope, Target: r.target,
			ComponentID: r.component, ProfileID: r.plans.profile},
		native: receipt, specDigest: target.GetCurrent().GetSpecDigest(), enrollment: enrollment,
	}, nil
}

func (r *assignmentDeploymentApproval) resolve(ctx context.Context, q launchadmission.DirectDeploymentApprovalQuery, stage *string,
) (*launchadmission.DirectApproval, error) {
	*stage = "target_read"
	target, err := r.readDeploymentTarget(ctx, q)
	if err != nil {
		return nil, err
	}
	*stage = "target_selection"
	selected, err := r.selectDeploymentTarget(ctx, q, target)
	if err != nil {
		return nil, err
	}
	scope, receipt := selected.plan.Scope, selected.native
	key := r.key
	key.Address = scope.Address
	pair := workloadfence.Pair{Generation: scope.AssignmentGeneration, Revision: scope.SpecRevision, TargetsDigest: scope.ProtectedTargetsDigest}
	effect := r.effect
	effect.Slot = effectSlot{ComponentID: r.component, ServiceAccountUID: receipt.ServiceAccountUID,
		SelectorLabels: map[string]string{assignmentWorkloadEnvironmentLabel: q.EnvironmentID}}
	*stage = "renderer_setup"
	renderer, err := deploymentrender.New(effect.rendererConfig(key, receipt.Object, r.images, nil))
	if err != nil {
		return nil, err
	}
	material := boundWorkloadPlanPreparation{
		material: r.plans.scopedPlanMaterial(key, receipt.Object, receipt.ServiceAccountUID, r.component, renderer), targets: r.targets,
	}

	var rendered json.RawMessage
	*stage = "fence_read"
	fence, err := workloadfence.NewInstallationOpenFenceReader(key.InstallationID, key.TargetID, r.controller, r.cluster, r.home, r.journal,
		func(ctx context.Context, key workloadfence.Key, object workloadfence.Object) (workloadfence.ObjectState, error) {
			if object != receipt.Object {
				return workloadfence.ObjectState{}, workloadfence.ErrStale
			}
			if rendered != nil {
				return r.kubernetes.ReadForReplicaSet(ctx, key, receipt, q.ReplicaSetName, kubeobserve.UID(q.ReplicaSetUID), rendered)
			}
			return r.kubernetes.Read(ctx, key, object)
		})
	if err != nil {
		return nil, err
	}
	readFence := func(ctx context.Context, query effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
		ctx = workloadfence.WithObservationFailureObserver(ctx, func(failure workloadfence.ObservationFailure) {
			if failure == workloadfence.ObservationFailurePending {
				*stage = "fence_pending"
			}
		})
		seen, err := fence.Observe(ctx, query.Scope.Address, pair)
		if err != nil || seen.State != workloadfence.Open || seen.WorkloadIdentity.ServiceAccountUID != receipt.ServiceAccountUID {
			return effectreadback.WorkloadFenceObservation{}, workloadfence.ErrUnavailable
		}
		return effectreadback.WorkloadFenceObservation{InventoryDigest: seen.InventoryDigest, SnapshotID: seen.SnapshotID,
			MeasuredAt: seen.MeasuredAt, ReadAt: seen.ReadAt, WorkloadIdentity: seen.WorkloadIdentity}, nil
	}
	var approval *launchadmission.DirectApproval
	verify := func(ctx context.Context, plan *effectreadback.WorkloadPlan) (bool, error) {
		*stage = "plan_verify"
		if plan == nil || plan.DirectDelivery == nil || plan.DirectDelivery.FederationTokenAudience == "" ||
			plan.ProfileID != q.ProfileID || plan.ProfileDigest != q.ProfileDigest || plan.LaunchPlanDigest != q.LaunchPlanDigest {
			return false, nil
		}
		*stage = "material_verify"
		_, current, err := material.readSelection(ctx, scope, selected.specDigest)
		if err != nil {
			return false, err
		}
		if current != selected.enrollment {
			return false, workloadfence.ErrStale
		}
		factory, err := material.materialFactory(current)
		if err != nil {
			return false, err
		}
		matched, err := factory.Verify(ctx, plan)
		if err != nil || !matched {
			return false, err
		}
		*stage = "approval_render"
		launch, err := renderer.RenderApprovedLaunch(ctx, key, target, plan)
		if err != nil {
			return false, err
		}
		approval, rendered = launch.DirectDeploymentApproval()
		return approval != nil, nil
	}
	*stage = "plan_read"
	planStage := *stage
	saved, err := effectreadback.ReadFencedApprovedWorkloadPlan(ctx, selected.plan, r.plans.storage, verify,
		func(ctx context.Context, query effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
			*stage = "fence_read"
			seen, err := readFence(ctx, query)
			if err == nil {
				*stage = "plan_read"
			}
			return seen, err
		},
		func(ctx context.Context, query effectreadback.WorkloadFenceQuery, _ effectreadback.WorkloadPlanMaterialObservation) (effectreadback.WorkloadFenceObservation, error) {
			planStage = *stage
			*stage = "fence_recheck"
			return readFence(ctx, query)
		},
	)
	if err != nil {
		return nil, workloadfence.ErrUnavailable
	}
	if saved == nil || approval == nil || rendered == nil {
		*stage = planStage
		return nil, workloadfence.ErrUnavailable
	}
	*stage = "selection_recheck"
	_, confirmed, err := material.readSelection(ctx, scope, selected.specDigest)
	if err != nil || confirmed != selected.enrollment {
		return nil, workloadfence.ErrStale
	}
	if memo := deploymentPodApprovalIn(ctx); memo != nil {
		*memo = deploymentPodApprovalMemo{query: q, selected: selected}
	}
	return approval, nil
}
