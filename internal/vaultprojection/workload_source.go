// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"maps"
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
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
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
// identity for a complete set of exact physical bindings, including current
// registration. The caller must establish the live workload scope separately.
type RuntimeBindingAuthority interface {
	AuthorizeRuntimeBindings(context.Context, vaultgrant.RuntimeBindingRequest) (bool, error)
}

// DatabaseBindingAuthority resolves logical database references and checks the
// installed identity against the external database owner's live grants.
type DatabaseBindingAuthority = referencemeta.DatabaseWorkloadReader

type WorkloadSlot struct {
	config   Config
	pin      WorkloadSlotConfig
	key      ProjectionKey
	bindings RuntimeBindingAuthority
	database DatabaseBindingAuthority
	job      *jobProjectionDependencies
	jobACL   *managedJobACL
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
	targets    workloadfederation.ActiveTargetReader
	plans      approvedWorkloadPlanReader
	profiles   effectreadback.WorkloadProfileReader
	fence      effectreadback.WorkloadFenceReader
	managedACL *managedDeploymentACL
}

type approvedWorkloadPlanReader interface {
	ReadWorkloadPlan(context.Context, effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error)
}

func NewJobWorkloadSlot(config Config, pin WorkloadSlotConfig, bindings RuntimeBindingAuthority,
	plans CurrentJobDeliveryReader, active ActiveJobReader, material effectreadback.WorkloadProfileVerifier, database DatabaseBindingAuthority,
) (*WorkloadSlot, error) {
	slot := newWorkloadSlot(config, pin, bindings, database)
	if slot == nil || !jwsv1.ValidID(pin.ControllerID) || plans == nil || active == nil || material == nil {
		return nil, ErrProjectionUnavailable
	}
	slot.job = &jobProjectionDependencies{plans: plans, active: active, material: material}
	return slot, nil
}

func NewDeploymentWorkloadSlot(config Config, pin WorkloadSlotConfig, bindings RuntimeBindingAuthority,
	targets workloadfederation.ActiveTargetReader, plans approvedWorkloadPlanReader, profiles effectreadback.WorkloadProfileReader,
	fence effectreadback.WorkloadFenceReader, database DatabaseBindingAuthority,
) (*WorkloadSlot, error) {
	slot := newWorkloadSlot(config, pin, bindings, database)
	if slot == nil || pin.ControllerID != "" || targets == nil || plans == nil || profiles == nil || fence == nil {
		return nil, ErrProjectionUnavailable
	}
	slot.deploy = &deploymentProjectionDependencies{targets: targets, plans: plans, profiles: profiles, fence: fence}
	return slot, nil
}

func newWorkloadSlot(config Config, pin WorkloadSlotConfig, bindings RuntimeBindingAuthority, database DatabaseBindingAuthority) *WorkloadSlot {
	key := ProjectionKey{InstallationID: config.InstallationID, ProfileDigest: config.ProfileDigest, SubjectID: "service_account:" + pin.ServiceAccountID}
	a := pin.Address
	if !key.Valid() || config.Endpoint.AuthMode != vaultkv.AuthProtectedOAuth || config.Endpoint.Validate() != nil ||
		!validWorkloadClients(config.WorkloadClients) ||
		(config.WorkloadClients[key.SubjectID] != "" && config.WorkloadClients[key.SubjectID] != pin.ClientID) ||
		!workloaddelivery.ValidDatabaseMounts(config.Endpoint, config.DatabaseMounts) || (len(config.DatabaseMounts) == 0) != (database == nil) ||
		!jwsv1.ValidID(pin.OwnerID) || !jwsv1.ValidID(pin.TargetID) || !jwsv1.ValidID(pin.ServiceAccountID) || !jwsv1.ValidID(pin.ClientID) ||
		!jwsv1.ValidID(a.AccountID) || !jwsv1.ValidID(a.ProjectID) || !jwsv1.ValidApplicationID(a.ApplicationID) || !jwsv1.ValidEnvironmentID(a.EnvironmentID) ||
		!jwsv1.ValidID(pin.ComponentID) || !jwsv1.ValidID(pin.ClusterID) || !jwsv1.ValidJTI(pin.NamespaceUID) || !jwsv1.ValidJTI(pin.ServiceAccountUID) ||
		!jwsv1.ValidID(pin.ProfileID) || !workloaddelivery.ValidMaterialDigest(pin.ProfileDigest) ||
		!workloaddelivery.ValidSubjectTokenAudience(pin.VaultAudience) || !workloaddelivery.ValidSubjectTokenAudience(pin.FederationAudience) ||
		pin.VaultAudience == pin.FederationAudience || bindings == nil {
		return nil
	}
	config.DatabaseMounts = slices.Clone(config.DatabaseMounts)
	config.WorkloadClients = maps.Clone(config.WorkloadClients)
	return &WorkloadSlot{config: config, pin: pin, key: key, bindings: bindings, database: database}
}

type workloadCurrent struct {
	scope         workloaddelivery.Scope
	placement     statusevidence.Scope
	target        store.FenceTarget
	material, acl string
	run           jobledger.ActiveRunQuery
	bindings      []RuntimeBinding
	database      []workloadDatabaseBinding
	databaseFacts []referencemeta.DatabaseWorkloadBinding
	prepareTarget *ioriv1.ControllerTarget
	rules         []vaultgrant.ACLProfile
}

type workloadDatabaseBinding struct {
	selector  referencemeta.DatabaseWorkloadSelector
	reference workloaddelivery.Reference
	digest    string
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

type deploymentSelection struct {
	target    *ioriv1.ControllerTarget
	scope     statusevidence.Scope
	protected []store.FenceTarget
	workload  store.FenceTarget
}

func (s *WorkloadSlot) selectDeployment(ctx context.Context) (*deploymentSelection, error) {
	pin := s.pin
	target, err := s.deploy.targets.GetTarget(ctx, pin.Address.EnvironmentID)
	if s.deploy.managedACL != nil && errors.Is(err, vaultgrant.ErrWorkloadTargetWithdrawn) && ctx.Err() == nil {
		return nil, nil
	}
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
	return &deploymentSelection{target: target, protected: protected, workload: want, scope: statusevidence.Scope{
		Address: pin.Address, AssignmentGeneration: summary.GetGeneration(), SpecRevision: summary.GetRevision(),
		ProtectedTargetsDigest: digest,
	}}, nil
}

func (s *WorkloadSlot) currentDeployment(ctx context.Context) (*workloadCurrent, error) {
	pin, deps := s.pin, s.deploy
	if deps.plans == nil || deps.profiles == nil {
		return nil, ErrProjectionUnavailable
	}
	selection, err := s.selectDeployment(ctx)
	if err != nil || selection == nil {
		return nil, err
	}
	scope := selection.scope
	var approved, live *effectreadback.WorkloadPlan
	group, read := errgroup.WithContext(ctx)
	group.Go(func() error {
		plan, err := deps.plans.ReadWorkloadPlan(read, effectreadback.WorkloadPlanQuery{
			Scope: scope, ProtectedTargets: selection.protected, ComponentID: pin.ComponentID, ProfileID: pin.ProfileID,
		})
		approved = plan
		return err
	})
	group.Go(func() error {
		plan, err := deps.profiles.ReadWorkloadProfile(read, effectreadback.WorkloadProfileQuery{
			InstallationID: s.key.InstallationID, Scope: scope, Target: selection.workload, ComponentID: pin.ComponentID, ProfileID: pin.ProfileID,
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
	if approved.Scope != scope || !sameWorkloadPlans(approved, live) {
		return nil, ErrProjectionUnavailable
	}
	return s.fromPlan(live, "workloads")
}

func sameWorkloadPlans(approved, live *effectreadback.WorkloadPlan) bool {
	if approved == nil || live == nil {
		return false
	}
	first, second := *approved, *live
	first.MeasuredAt, first.ReadAt, second.MeasuredAt, second.ReadAt = time.Time{}, time.Time{}, time.Time{}, time.Time{}
	return reflect.DeepEqual(first, second)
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
	if plan != nil && !workloaddelivery.ValidMaterialDigest(plan.ACLDigest) {
		return nil, ErrProjectionUnavailable
	}
	return s.projectionForPlan(plan, kind)
}

func (s *WorkloadSlot) projectionForPlan(plan *effectreadback.WorkloadPlan, kind string) (*workloadCurrent, error) {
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
		!workloaddelivery.ValidMaterialDigest(plan.Scope.ProtectedTargetsDigest) ||
		!workloaddelivery.ValidMaterialDigest(plan.DirectDelivery.MaterialDigest) {
		return nil, ErrProjectionUnavailable
	}
	scope := s.deliveryScope(plan.Scope, plan.LaunchPlanDigest)
	current := &workloadCurrent{scope: scope, placement: plan.Scope, target: plan.Target,
		material: plan.DirectDelivery.MaterialDigest, acl: plan.ACLDigest}
	if !scope.Valid() || !readWorkloadRules(current, s.pin.Address, s.config, plan.Bindings, plan.Render) {
		return nil, ErrProjectionUnavailable
	}
	return current, nil
}

func (s *WorkloadSlot) deliveryScope(scope statusevidence.Scope, launchDigest string) workloaddelivery.Scope {
	pin, address := s.pin, scope.Address
	return workloaddelivery.Scope{InstallationID: s.key.InstallationID, ClusterID: pin.ClusterID, AccountID: address.AccountID,
		ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
		ComponentID: pin.ComponentID, NamespaceUID: pin.NamespaceUID, ServiceAccountUID: pin.ServiceAccountUID, ProfileID: pin.ProfileID,
		ProfileDigest: pin.ProfileDigest, LaunchPlanDigest: launchDigest, VaultNamespace: s.config.Endpoint.Namespace,
		AssignmentGeneration: strconv.FormatInt(scope.AssignmentGeneration, 10), Revision: strconv.FormatInt(scope.SpecRevision, 10)}
}

func readWorkloadRules(current *workloadCurrent, address store.Address, config Config,
	bindings []statusevidence.Binding, rendered []effectreadback.WorkloadRenderBinding,
) bool {
	if rendered == nil || bindings == nil || len(rendered) != len(bindings) {
		return false
	}
	bySlot := make(map[string]statusevidence.Binding, len(bindings))
	for _, binding := range bindings {
		if _, exists := bySlot[binding.Slot]; exists {
			return false
		}
		bySlot[binding.Slot] = binding
	}
	for _, render := range rendered {
		binding, exists := bySlot[render.Slot]
		reference := workloaddelivery.Reference{Path: render.VaultDataPath, Version: strconv.FormatInt(int64(render.VaultKVVersion), 10)}
		if !exists || !workloaddelivery.ValidBinding(workloaddelivery.Binding{
			Kind: binding.Kind, Key: render.Key, FileName: render.FileName, Reference: reference, DatabaseBindingDigest: render.DatabaseBindingDigest}) {
			return false
		}
		acl := vaultgrant.ACLProfile{Path: reference.Path, Capability: "read"}
		if binding.Kind == "database" {
			if !validDatabaseRule(config.DatabaseMounts, acl) {
				return false
			}
			current.database = append(current.database, workloadDatabaseBinding{
				selector:  referencemeta.DatabaseWorkloadSelector{Slot: binding.Slot, SourceID: binding.ID, Version: binding.Version, Key: render.Key},
				reference: reference, digest: render.DatabaseBindingDigest,
			})
		} else {
			version, err := strconv.ParseInt(binding.Version, 10, 64)
			if err != nil || version < 1 || strconv.FormatInt(version, 10) != binding.Version {
				return false
			}
			var kv vaultkv.Client
			path, err := kv.Path(vaultkv.Target{AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID,
				EnvironmentID: address.EnvironmentID, Kind: vaultkv.Kind(binding.Kind), ResourceID: binding.ID, Version: version})
			if err != nil || reference.Path != config.Endpoint.KVMount+"/data/"+path {
				return false
			}
			current.bindings = append(current.bindings, RuntimeBinding{Kind: binding.Kind, ResourceID: binding.ID,
				Version: binding.Version, Key: render.Key, Path: reference.Path, PhysicalVersion: reference.Version})
			// This policy belongs to the primary JWT namespace. Database
			// credentials are read in the registered child namespace only.
			current.rules = append(current.rules, acl)
		}
		delete(bySlot, render.Slot)
	}
	return len(bySlot) == 0
}

func (s *WorkloadSlot) authorize(ctx context.Context, current *workloadCurrent) (bool, []referencemeta.DatabaseWorkloadBinding, error) {
	return s.authorizePlan(ctx, current, false)
}

func (s *WorkloadSlot) authorizePlan(ctx context.Context, current *workloadCurrent, requireEnrollment bool) (bool, []referencemeta.DatabaseWorkloadBinding, error) {
	if requireEnrollment || len(current.bindings) != 0 {
		allowed, err := s.authorizeManagedBindings(ctx, current)
		if err != nil || !allowed {
			return false, nil, err
		}
	}
	if len(current.database) == 0 {
		return true, nil, nil
	}
	if s.database == nil {
		return false, nil, ErrProjectionUnavailable
	}
	selectors := make([]referencemeta.DatabaseWorkloadSelector, len(current.database))
	for i, binding := range current.database {
		selectors[i] = binding.selector
	}
	observed, err := s.database.ReadWorkloadBindings(ctx, referencemeta.DatabaseWorkloadQuery{
		Scope: current.scope, ServiceAccountID: s.pin.ServiceAccountID, ClientID: s.pin.ClientID, Selectors: selectors,
	})
	if err != nil || ctx.Err() != nil {
		return false, nil, ErrProjectionUnavailable
	}
	if observed == nil {
		return false, nil, nil
	}
	if len(observed) != len(selectors) {
		return false, nil, ErrProjectionUnavailable
	}
	matchesPlan := true
	for i, fact := range observed {
		expected := current.database[i]
		if fact.Selector != expected.selector || !fact.ValidForScope(s.config.Endpoint, s.config.DatabaseMounts, current.scope) {
			return false, nil, ErrProjectionUnavailable
		}
		digest, err := fact.BindingDigest()
		if err != nil {
			return false, nil, ErrProjectionUnavailable
		}
		if fact.Reference != expected.reference {
			matchesPlan = false
		} else if digest != expected.digest {
			return false, nil, ErrProjectionUnavailable
		}
	}
	return matchesPlan, observed, nil
}

func (s *WorkloadSlot) authorizeManagedBindings(ctx context.Context, current *workloadCurrent) (bool, error) {
	attempt, err := uuid.NewRandom()
	if err != nil {
		return false, ErrProjectionUnavailable
	}
	bindings := make([]RuntimeBinding, len(current.bindings))
	copy(bindings, current.bindings)
	return s.bindings.AuthorizeRuntimeBindings(ctx, vaultgrant.RuntimeBindingRequest{
		InstallationID: s.key.InstallationID, VaultProfileDigest: s.key.ProfileDigest, AttemptID: attempt.String(),
		Scope: current.scope, SubjectID: s.key.SubjectID, ClientID: s.pin.ClientID, Bindings: bindings,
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
