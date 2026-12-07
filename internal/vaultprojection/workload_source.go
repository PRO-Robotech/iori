// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

type WorkloadSlotConfig struct {
	Address                           store.Address
	OwnerID, TargetID, ControllerID   string
	ComponentID, ClusterID            string
	NamespaceUID, ServiceAccountUID   string
	ServiceAccountID, ClientID        string
	ProfileID, ProfileDigest          string
	VaultAudience, FederationAudience string
}

// RuntimeBinding identifies a logical binding and the independently derived
// physical KV coordinate. The binding carries neither values nor credentials.
type RuntimeBinding = vaultgrant.RuntimeBinding

// RuntimeBindingAuthority freshly authorizes the exact installed workload
// identity for the physical bindings derived from an approved plan. Each
// answer must cover the complete set, including current registration.
type RuntimeBindingAuthority interface {
	AuthorizeRuntimeBindings(context.Context, vaultgrant.RuntimeBindingRequest) (bool, error)
}

type WorkloadSlot struct {
	config   Config
	pin      WorkloadSlotConfig
	key      ProjectionKey
	bindings RuntimeBindingAuthority
	job      *jobProjectionDependencies
	deploy   *deploymentProjectionDependencies
}

// CurrentJobDeliveryReader reads the current WAL-confirmed sealed Job plan.
type CurrentJobDeliveryReader interface {
	ReadCurrentJobDelivery(context.Context) (*jobplatform.ProtectedJobDelivery, error)
}

type ActiveJobReader interface {
	ObserveActiveRun(context.Context, jobledger.ActiveRunQuery) error
}

type jobProjectionDependencies struct {
	plans    CurrentJobDeliveryReader
	active   ActiveJobReader
	material effectreadback.WorkloadProfileVerifier
}

type deploymentProjectionDependencies struct {
	targets  workloadfederation.ActiveTargetReader
	plans    approvedWorkloadPlanReader
	profiles effectreadback.WorkloadProfileReader
	fence    effectreadback.WorkloadFenceReader
}

type approvedWorkloadPlanReader interface {
	ReadWorkloadPlan(context.Context, effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error)
}

func NewJobWorkloadSlot(config Config, pin WorkloadSlotConfig, bindings RuntimeBindingAuthority,
	plans CurrentJobDeliveryReader, active ActiveJobReader, material effectreadback.WorkloadProfileVerifier,
) (*WorkloadSlot, error) {
	slot := newWorkloadSlot(config, pin, bindings)
	if slot == nil || !jwsv1.ValidID(pin.ControllerID) || plans == nil || active == nil || material == nil {
		return nil, ErrProjectionUnavailable
	}
	slot.job = &jobProjectionDependencies{plans: plans, active: active, material: material}
	return slot, nil
}

func NewDeploymentWorkloadSlot(config Config, pin WorkloadSlotConfig, bindings RuntimeBindingAuthority,
	targets workloadfederation.ActiveTargetReader, plans approvedWorkloadPlanReader, profiles effectreadback.WorkloadProfileReader,
	fence effectreadback.WorkloadFenceReader,
) (*WorkloadSlot, error) {
	slot := newWorkloadSlot(config, pin, bindings)
	if slot == nil || pin.ControllerID != "" || targets == nil || plans == nil || profiles == nil || fence == nil {
		return nil, ErrProjectionUnavailable
	}
	slot.deploy = &deploymentProjectionDependencies{targets: targets, plans: plans, profiles: profiles, fence: fence}
	return slot, nil
}

func newWorkloadSlot(config Config, pin WorkloadSlotConfig, bindings RuntimeBindingAuthority) *WorkloadSlot {
	key := ProjectionKey{InstallationID: config.InstallationID, ProfileDigest: config.ProfileDigest, SubjectID: "service_account:" + pin.ServiceAccountID}
	a := pin.Address
	if !key.Valid() || config.Endpoint.AuthMode != vaultkv.AuthProtectedOAuth || config.Endpoint.Validate() != nil ||
		!jwsv1.ValidID(pin.OwnerID) || !jwsv1.ValidID(pin.TargetID) || !jwsv1.ValidID(pin.ServiceAccountID) || !jwsv1.ValidID(pin.ClientID) ||
		!jwsv1.ValidID(a.AccountID) || !jwsv1.ValidID(a.ProjectID) || !jwsv1.ValidApplicationID(a.ApplicationID) || !jwsv1.ValidEnvironmentID(a.EnvironmentID) ||
		!jwsv1.ValidID(pin.ComponentID) || !jwsv1.ValidID(pin.ClusterID) || !jwsv1.ValidJTI(pin.NamespaceUID) || !jwsv1.ValidJTI(pin.ServiceAccountUID) ||
		!jwsv1.ValidID(pin.ProfileID) || !workloaddelivery.ValidMaterialDigest(pin.ProfileDigest) ||
		!workloaddelivery.ValidSubjectTokenAudience(pin.VaultAudience) || !workloaddelivery.ValidSubjectTokenAudience(pin.FederationAudience) ||
		pin.VaultAudience == pin.FederationAudience || bindings == nil {
		return nil
	}
	return &WorkloadSlot{config: config, pin: pin, key: key, bindings: bindings}
}

type workloadCurrent struct {
	scope         workloaddelivery.Scope
	placement     statusevidence.Scope
	target        store.FenceTarget
	material, acl string
	run           jobledger.ActiveRunQuery
	bindings      []RuntimeBinding
	rules         []vaultgrant.ACLProfile
}

func (s *WorkloadSlot) current(ctx context.Context) (*workloadCurrent, error) {
	if ctx.Err() != nil {
		return nil, ErrProjectionUnavailable
	}
	if s.job != nil {
		return s.currentJob(ctx)
	}
	return s.currentDeployment(ctx)
}

func (s *WorkloadSlot) currentDeployment(ctx context.Context) (*workloadCurrent, error) {
	pin, deps := s.pin, s.deploy
	target, err := deps.targets.GetTarget(ctx, pin.Address.EnvironmentID)
	if err != nil || ctx.Err() != nil {
		return nil, ErrProjectionUnavailable
	}
	summary := target.GetTarget()
	addr := summary.GetAddress()
	if addr.GetAccountId() != pin.Address.AccountID || addr.GetProjectId() != pin.Address.ProjectID ||
		addr.GetApplicationId() != pin.Address.ApplicationID || addr.GetEnvironmentId() != pin.Address.EnvironmentID ||
		summary.GetGeneration() < 1 || (summary.GetMode() != "active" && summary.GetMode() != "pending_barrier") ||
		(target.GetPlanState() != "usable" && target.GetPlanState() != "outdated") {
		return nil, ErrProjectionUnavailable
	}
	protected := make([]store.FenceTarget, 0, len(target.GetProtectedTargets()))
	for _, item := range target.GetProtectedTargets() {
		protected = append(protected, store.FenceTarget{Kind: item.GetKind(), TargetID: item.GetTargetId()})
	}
	canonical, digest, ok := store.CanonicalFenceTargets(protected)
	if !ok || digest != target.GetProtectedTargetsDigest() || !slices.Equal(canonical, protected) {
		return nil, ErrProjectionUnavailable
	}
	want := store.FenceTarget{Kind: "workloads", TargetID: pin.TargetID}
	if summary.GetMode() == "pending_barrier" || target.GetPlanState() == "outdated" || !slices.Contains(protected, want) {
		return nil, nil
	}
	snapshot := target.GetCurrent()
	if summary.GetRevision() == 0 && summary.Revision == nil && snapshot == nil {
		return nil, nil
	}
	if summary.GetRevision() < 1 || snapshot.GetRevision() != summary.GetRevision() || snapshot.GetSpec() == nil ||
		!workloaddelivery.ValidMaterialDigest(snapshot.GetSpecDigest()) {
		return nil, ErrProjectionUnavailable
	}
	scope := statusevidence.Scope{Address: pin.Address, AssignmentGeneration: summary.GetGeneration(),
		SpecRevision: summary.GetRevision(), ProtectedTargetsDigest: digest}
	var approved, live *effectreadback.WorkloadPlan
	group, read := errgroup.WithContext(ctx)
	group.Go(func() error {
		plan, err := deps.plans.ReadWorkloadPlan(read, effectreadback.WorkloadPlanQuery{
			Scope: scope, ProtectedTargets: protected, ComponentID: pin.ComponentID, ProfileID: pin.ProfileID,
		})
		approved = plan
		return err
	})
	group.Go(func() error {
		plan, err := deps.profiles.ReadWorkloadProfile(read, effectreadback.WorkloadProfileQuery{
			InstallationID: s.key.InstallationID, Scope: scope, Target: want, ComponentID: pin.ComponentID, ProfileID: pin.ProfileID,
		})
		live = plan
		return err
	})
	if group.Wait() != nil || ctx.Err() != nil {
		return nil, ErrProjectionUnavailable
	}
	if approved == nil || live == nil {
		return nil, nil
	}
	first, second := *approved, *live
	first.MeasuredAt, first.ReadAt, second.MeasuredAt, second.ReadAt = time.Time{}, time.Time{}, time.Time{}, time.Time{}
	if first.Scope != scope || !reflect.DeepEqual(first, second) {
		return nil, ErrProjectionUnavailable
	}
	return s.fromPlan(live, "workloads")
}

func (s *WorkloadSlot) currentJob(ctx context.Context) (*workloadCurrent, error) {
	approved, err := s.job.plans.ReadCurrentJobDelivery(ctx)
	if ctx.Err() != nil {
		return nil, ErrProjectionUnavailable
	}
	if errors.Is(err, jobledger.ErrDenied) || errors.Is(err, jobledger.ErrStale) {
		return nil, nil
	}
	if err != nil || approved == nil {
		return nil, ErrProjectionUnavailable
	}
	run, pin := approved.Run, s.pin
	if !run.Gate.Open || run.Gate.Scope != (jobledger.Scope{InstallationID: s.key.InstallationID, OwnerID: pin.OwnerID,
		TargetID: pin.TargetID, Address: pin.Address}) || run.Gate.ControllerID != pin.ControllerID ||
		run.JobUID != "" || run.Key.InstallationID != s.key.InstallationID || run.Key.Address != pin.Address || run.Key.ComponentID != pin.ComponentID ||
		!jwsv1.ValidID(run.Key.RunKey) || run.Slot.Name != jobledger.JobName(run.Key) || run.Slot.Namespace != pin.Address.AccountID ||
		run.Slot.NamespaceUID != pin.NamespaceUID || run.Slot.ClusterID != pin.ClusterID ||
		!workloaddelivery.ValidMaterialDigest(run.DefinitionDigest) || !workloaddelivery.ValidMaterialDigest(run.ChangeDigest) {
		return nil, ErrProjectionUnavailable
	}
	current, err := s.fromPlan(approved.Profile, "jobs")
	if err != nil || current == nil {
		return nil, err
	}
	if current.placement.AssignmentGeneration != run.Gate.Pair.Generation || current.placement.SpecRevision != run.Gate.Pair.Revision ||
		current.placement.ProtectedTargetsDigest != run.Gate.Pair.TargetsDigest {
		return nil, ErrProjectionUnavailable
	}
	valid, err := s.job.material(ctx, approved.Profile)
	if err != nil || ctx.Err() != nil {
		return nil, ErrProjectionUnavailable
	}
	if !valid {
		return nil, nil
	}
	current.run = run
	return current, nil
}

func (s *WorkloadSlot) fromPlan(plan *effectreadback.WorkloadPlan, kind string) (*workloadCurrent, error) {
	pin := s.pin
	if plan == nil {
		return nil, nil
	}
	if plan.Scope.Address != pin.Address || plan.Target != (store.FenceTarget{Kind: kind, TargetID: pin.TargetID}) ||
		plan.ComponentID != pin.ComponentID || plan.ClusterID != pin.ClusterID || plan.NamespaceUID != pin.NamespaceUID ||
		plan.ServiceAccountUID != pin.ServiceAccountUID || plan.ProfileID != pin.ProfileID || plan.ProfileDigest != pin.ProfileDigest ||
		plan.VaultRole != "" || plan.VaultAuthMount != "" || plan.VaultAudience != pin.VaultAudience || plan.DirectDelivery == nil ||
		plan.DirectDelivery.FederationTokenAudience != pin.FederationAudience ||
		!workloaddelivery.ValidFederatedAudiences(plan.DirectDelivery.SubjectTokenAudience, pin.FederationAudience, pin.VaultAudience) ||
		!workloaddelivery.ValidMaterialDigest(plan.Scope.ProtectedTargetsDigest) || !workloaddelivery.ValidMaterialDigest(plan.ACLDigest) ||
		!workloaddelivery.ValidMaterialDigest(plan.DirectDelivery.MaterialDigest) {
		return nil, ErrProjectionUnavailable
	}
	address := pin.Address
	scope := workloaddelivery.Scope{InstallationID: s.key.InstallationID, ClusterID: pin.ClusterID, AccountID: address.AccountID,
		ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
		ComponentID: pin.ComponentID, NamespaceUID: pin.NamespaceUID, ServiceAccountUID: pin.ServiceAccountUID, ProfileID: pin.ProfileID,
		ProfileDigest: pin.ProfileDigest, LaunchPlanDigest: plan.LaunchPlanDigest, VaultNamespace: s.config.Endpoint.Namespace,
		AssignmentGeneration: strconv.FormatInt(plan.Scope.AssignmentGeneration, 10), Revision: strconv.FormatInt(plan.Scope.SpecRevision, 10)}
	bindings, rules, ok := workloadRules(address, s.config.Endpoint.KVMount, plan)
	if !scope.Valid() || !ok {
		return nil, ErrProjectionUnavailable
	}
	return &workloadCurrent{scope: scope, placement: plan.Scope, target: plan.Target,
		material: plan.DirectDelivery.MaterialDigest, acl: plan.ACLDigest, bindings: bindings, rules: rules}, nil
}

func workloadRules(address store.Address, mount string, plan *effectreadback.WorkloadPlan) ([]RuntimeBinding, []vaultgrant.ACLProfile, bool) {
	if plan.Render == nil || plan.Bindings == nil || len(plan.Render) != len(plan.Bindings) {
		return nil, nil, false
	}
	bySlot := make(map[string]statusevidence.Binding, len(plan.Bindings))
	for _, binding := range plan.Bindings {
		if _, exists := bySlot[binding.Slot]; exists {
			return nil, nil, false
		}
		bySlot[binding.Slot] = binding
	}
	items := make([]RuntimeBinding, 0, len(bySlot))
	rules := make([]vaultgrant.ACLProfile, 0, len(bySlot))
	for _, render := range plan.Render {
		binding, exists := bySlot[render.Slot]
		version, err := strconv.ParseInt(binding.Version, 10, 64)
		if !exists || err != nil || version < 1 || strconv.FormatInt(version, 10) != binding.Version ||
			(binding.Kind != "secret" && binding.Kind != "config") || render.VaultKVVersion != 1 {
			return nil, nil, false
		}
		var kv vaultkv.Client
		path, err := kv.Path(vaultkv.Target{AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID,
			EnvironmentID: address.EnvironmentID, Kind: vaultkv.Kind(binding.Kind), ResourceID: binding.ID, Version: version})
		ref := RuntimeBinding{Kind: binding.Kind, ResourceID: binding.ID, Version: binding.Version, Key: render.Key,
			Path: mount + "/data/" + path, PhysicalVersion: "1"}
		if err != nil || ref.Path != render.VaultDataPath || !workloaddelivery.ValidBinding(workloaddelivery.Binding{
			Kind: ref.Kind, Key: ref.Key, FileName: render.FileName,
			Reference: workloaddelivery.Reference{Path: ref.Path, Version: ref.PhysicalVersion}}) {
			return nil, nil, false
		}
		delete(bySlot, render.Slot)
		items = append(items, ref)
		rules = append(rules, vaultgrant.ACLProfile{Path: ref.Path, Capability: "read"})
	}
	return items, rules, len(bySlot) == 0
}

func (s *WorkloadSlot) authorize(ctx context.Context, current *workloadCurrent) (bool, error) {
	if len(current.bindings) == 0 {
		return true, nil
	}
	attempt, err := uuid.NewRandom()
	if err != nil {
		return false, ErrProjectionUnavailable
	}
	return s.bindings.AuthorizeRuntimeBindings(ctx, vaultgrant.RuntimeBindingRequest{
		InstallationID: s.key.InstallationID, VaultProfileDigest: s.key.ProfileDigest, AttemptID: attempt.String(),
		Scope: current.scope, SubjectID: s.key.SubjectID, ClientID: s.pin.ClientID, Bindings: slices.Clone(current.bindings),
	})
}

func (s *WorkloadSlot) active(ctx context.Context, current *workloadCurrent, q workloadfederation.WorkloadProjectionQuery) (bool, error) {
	pin := s.pin
	expected := workloadfederation.WorkloadProjectionQuery{Scope: current.scope, Vault: s.config.Endpoint, FenceTargetID: pin.TargetID,
		ProtectedTargetsDigest: current.placement.ProtectedTargetsDigest, MaterialDigest: current.material, ACLDigest: current.acl,
		VaultAudience: pin.VaultAudience, ServiceAccountID: pin.ServiceAccountID, ClientID: pin.ClientID}
	if s.job != nil {
		run := current.run
		expected.Job = workloadgrant.JobProvenance{OwnerID: pin.OwnerID, TargetID: pin.TargetID, ControllerID: pin.ControllerID,
			RunKey: run.Key.RunKey, Name: run.Slot.Name, UID: q.Job.UID, DefinitionDigest: run.DefinitionDigest, ChangeDigest: run.ChangeDigest}
		digest, valid := workloadfederation.WorkloadJobFenceDigest(expected)
		expected.FenceInventoryDigest = digest
		if !valid || q != expected {
			return false, nil
		}
		run.JobUID = expected.Job.UID
		if err := s.job.active.ObserveActiveRun(ctx, run); err != nil || ctx.Err() != nil {
			if ctx.Err() == nil && (errors.Is(err, jobledger.ErrDenied) || errors.Is(err, jobledger.ErrStale)) {
				return false, nil
			}
			return false, ErrProjectionUnavailable
		}
		return true, nil
	}
	// Compare the whole claim before contacting the fence. Its live digest is
	// selected by the effect owner and checked later in this method.
	expected.FenceInventoryDigest = q.FenceInventoryDigest
	if q != expected {
		return false, nil
	}
	fence, err := s.deploy.fence.ReadWorkloadFence(ctx, effectreadback.WorkloadFenceQuery{InstallationID: s.key.InstallationID,
		Scope: current.placement, Target: current.target})
	if err != nil || ctx.Err() != nil || !workloaddelivery.ValidMaterialDigest(fence.InventoryDigest) || fence.MeasuredAt.IsZero() ||
		fence.ReadAt.Before(fence.MeasuredAt) || !jwsv1.ValidID(fence.SnapshotID) {
		return false, ErrProjectionUnavailable
	}
	return fence.InventoryDigest == q.FenceInventoryDigest, nil
}
