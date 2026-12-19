// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"regexp"
	"slices"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type TargetReader interface {
	BoundController() (controllerID, accountID string)
	GetTarget(context.Context, string) (*ioriv1.ControllerTarget, error)
}

type PlanReader interface {
	ReadWorkloadPlan(context.Context, effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error)
}

type Renderer interface {
	Render(context.Context, workloadfence.Key, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan) (workloadfence.WorkloadChange, error)
}

type AuthorityConfig struct {
	Key          workloadfence.Key
	Object       workloadfence.Object
	ControllerID string
	// ControllerHomeAccountID opts an exact ordinary workload owner into the
	// installation controller transport. The effect key retains its own Account.
	ControllerHomeAccountID string
	ComponentID             string
	Targets                 TargetReader // Bound to the exact controller mTLS and Kaname credentials.
	Plans                   PlanReader   // Bound to the separate workload-plan renderer credentials.
	Renderer                Renderer
	ManagedRoute            *routeledger.Scope
	Barrier                 *fenceproof.Verifier
	TransitionBarrier       *fenceproof.TransitionVerifier
	TrustedImages           TrustedImageValidator
}

// Authority is installed in the trusted part of one controller. The reader
// authenticates as that controller on each protected Iori call.
type Authority struct{ cfg AuthorityConfig }

var _ workloadfence.Authority = (*Authority)(nil)
var _ workloadfence.TransitionAuthority = (*Authority)(nil)
var _ workloadfence.TransitionOpeningAuthority = (*Authority)(nil)
var _ workloadfence.TrustedAuthority = (*Authority)(nil)
var _ workloadfence.RetirementAuthority = (*Authority)(nil)

var subjectPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
var componentPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

func NewAuthority(cfg AuthorityConfig) (*Authority, error) {
	if cfg.Targets == nil || cfg.Plans == nil || cfg.Renderer == nil ||
		!subjectPattern.MatchString(cfg.ControllerID) || !componentPattern.MatchString(cfg.ComponentID) ||
		cfg.Key.InstallationID == "" || cfg.Key.OwnerID == "" || cfg.Key.TargetID == "" ||
		cfg.Key.Address.AccountID == "" || cfg.Key.Address.ProjectID == "" ||
		cfg.Key.Address.ApplicationID == "" || cfg.Key.Address.EnvironmentID == "" ||
		cfg.Object.Namespace != cfg.Key.Address.AccountID || cfg.Object.NamespaceUID == "" ||
		cfg.Object.ClusterID == "" || cfg.Object.Name == "" || cfg.Object.UID == "" {
		return nil, workloadfence.ErrInvalid
	}
	home := cfg.Key.Address.AccountID
	if cfg.ControllerHomeAccountID != "" {
		if !subjectPattern.MatchString(cfg.ControllerHomeAccountID) || cfg.ControllerHomeAccountID == home || cfg.ManagedRoute != nil {
			return nil, workloadfence.ErrInvalid
		}
		home = cfg.ControllerHomeAccountID
	}
	controller, account := cfg.Targets.BoundController()
	if controller != cfg.ControllerID || account != home {
		return nil, workloadfence.ErrInvalid
	}
	if cfg.ManagedRoute != nil {
		route := *cfg.ManagedRoute
		if !route.Valid() || route.InstallationID != cfg.Key.InstallationID || route.Address != cfg.Key.Address {
			return nil, workloadfence.ErrInvalid
		}
		cfg.ManagedRoute = &route
	}
	return &Authority{cfg: cfg}, nil
}

func (a *Authority) AuthorizeGate(ctx context.Context, action workloadfence.GateAction, key workloadfence.Key, pair workloadfence.Pair, controller string) error {
	_, _, err := a.freshTarget(ctx, action, key, pair, controller)
	return err
}

// AuthorizeInstalledProof binds the proof profile to the current authenticated
// target, including its exact pending assignment and policy epochs.
func (a *Authority) AuthorizeInstalledProof(ctx context.Context, key workloadfence.Key, pair workloadfence.Pair,
	controller string) (*fenceproof.TransitionIntent, error) {
	target, _, err := a.freshTarget(ctx, workloadfence.PrepareGate, key, pair, controller)
	if err != nil {
		return nil, err
	}
	intent, err := pendingTransition(target, key.InstallationID, key.Address, controller)
	if err != nil {
		return nil, workloadfence.ErrUnavailable
	}
	return intent, nil
}

// AuthorizeBaseAdmission permits a new effect only under an explicit base
// policy from the same active target snapshot used to authorize the gate.
func (a *Authority) AuthorizeBaseAdmission(ctx context.Context, key workloadfence.Key, pair workloadfence.Pair,
	controller string) (workloadfence.BaseAdmission, error) {
	target, _, err := a.freshTarget(ctx, workloadfence.OpenGate, key, pair, controller)
	if err != nil {
		return workloadfence.BaseAdmission{}, err
	}
	return a.baseAdmission(target, key, pair, controller)
}

func (a *Authority) baseAdmission(target *ioriv1.ControllerTarget, key workloadfence.Key, pair workloadfence.Pair,
	controller string) (workloadfence.BaseAdmission, error) {
	policy := target.GetTrustedBuildState()
	if policy == nil || len(policy.ProtoReflect().GetUnknown()) != 0 || policy.GetMode() != "base" ||
		policy.GetTransitionOpen() ||
		policy.GetAssignmentGeneration() != pair.Generation || policy.GetGeneration() < 0 ||
		policy.GetPolicyId() != "" || policy.GetPolicyRevision() != "" || policy.GetPolicyDigest() != "" ||
		len(policy.GetRequiredPlatforms()) == 0 {
		return workloadfence.BaseAdmission{}, workloadfence.ErrUnavailable
	}
	admission := workloadfence.BaseAdmission{Key: key, Pair: pair, ControllerIdentity: controller,
		PolicyGeneration: policy.GetGeneration()}
	if policy.GetTransition() != nil {
		pin := target.GetActiveTrustedBuildBarrier()
		if a.cfg.Barrier == nil || a.cfg.TransitionBarrier == nil || !validActivationPin(pin) {
			return workloadfence.BaseAdmission{}, workloadfence.ErrUnavailable
		}
		if _, err := publishedTransition(target, key.InstallationID, key.Address, controller); err != nil {
			return workloadfence.BaseAdmission{}, workloadfence.ErrUnavailable
		}
		admission.ActivationDigest = pin.GetBundleDigest()
	} else if target.GetActiveTrustedBuildBarrier() != nil {
		return workloadfence.BaseAdmission{}, workloadfence.ErrUnavailable
	}
	return admission, nil
}

// AuthorizeRetirement requires the exact open episode from the same trusted
// target snapshot that proves current absence of the installed component.
func (a *Authority) AuthorizeRetirement(ctx context.Context, key workloadfence.Key, pair workloadfence.Pair, controller string,
	episode store.WorkloadRetirement) error {
	if a == nil || episode.ComponentID != a.cfg.ComponentID {
		return workloadfence.ErrDenied
	}
	target, _, err := a.freshTarget(ctx, workloadfence.OpenGate, key, pair, controller)
	if err != nil {
		return err
	}
	rows := target.GetWorkloadRetirements()
	if len(rows) > store.MaxWorkloadRetirements {
		return workloadfence.ErrUnavailable
	}
	retirements := make([]store.WorkloadRetirement, len(rows))
	for i, row := range rows {
		retirements[i] = store.WorkloadRetirement{ComponentID: row.GetComponentId(), ComponentKind: row.GetComponentKind(),
			RemovedAtRevision: row.GetRemovedAtRevision()}
	}
	if !store.ValidWorkloadRetirements(retirements, target.GetMoreWorkloadRetirements(), pair.Revision) {
		return workloadfence.ErrUnavailable
	}
	if !slices.Contains(retirements, episode) {
		return workloadfence.ErrDenied
	}
	_, err = a.retireChange(target.GetCurrent())
	return err
}

func (a *Authority) LoadChange(ctx context.Context, key workloadfence.Key, request workloadfence.WorkRequest) (workloadfence.WorkloadChange, error) {
	if a == nil || request.ComponentID != a.cfg.ComponentID || request.Pair.Revision < 1 ||
		(request.Deactivate && (request.Retire || a.cfg.ManagedRoute == nil)) {
		return workloadfence.WorkloadChange{}, workloadfence.ErrDenied
	}
	target, inventory, err := a.freshTarget(ctx, workloadfence.OpenGate, key, request.Pair, request.ControllerIdentity)
	if err != nil {
		return workloadfence.WorkloadChange{}, err
	}
	if request.Retire {
		return a.retireChange(target.GetCurrent())
	}
	if request.Deactivate {
		return a.deactivateChange(target, inventory, request.Pair.Revision)
	}

	scope := statusevidence.Scope{Address: key.Address, AssignmentGeneration: request.Pair.Generation,
		SpecRevision: request.Pair.Revision, ProtectedTargetsDigest: request.Pair.TargetsDigest}
	selection := store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}
	started := time.Now()
	plan, err := a.cfg.Plans.ReadWorkloadPlan(ctx, effectreadback.WorkloadPlanQuery{
		Scope: scope, ProtectedTargets: inventory, ComponentID: request.ComponentID,
	})
	if err != nil || ctx.Err() != nil || plan == nil || plan.Scope != scope || plan.Target != selection ||
		plan.ComponentID != request.ComponentID || plan.ClusterID != a.cfg.Object.ClusterID ||
		plan.NamespaceUID != a.cfg.Object.NamespaceUID || plan.MeasuredAt.IsZero() ||
		plan.ReadAt.Before(plan.MeasuredAt) || plan.ReadAt.Before(started.Add(-5*time.Second)) ||
		plan.ReadAt.After(time.Now().Add(5*time.Second)) {
		return workloadfence.WorkloadChange{}, workloadfence.ErrUnavailable
	}
	change, err := a.cfg.Renderer.Render(ctx, key, target, plan)
	if err != nil || ctx.Err() != nil {
		return workloadfence.WorkloadChange{}, workloadfence.ErrUnavailable
	}
	return change, nil
}

func (a *Authority) deactivateChange(target *ioriv1.ControllerTarget, inventory []store.FenceTarget, revision int64) (workloadfence.WorkloadChange, error) {
	route := *a.cfg.ManagedRoute
	if !slices.Contains(inventory, store.FenceTarget{Kind: "routes", TargetID: route.TargetID}) {
		return workloadfence.WorkloadChange{}, workloadfence.ErrDenied
	}
	var current routeTarget
	if err := current.loadSnapshot(target, revision); err != nil {
		return workloadfence.WorkloadChange{}, workloadfence.ErrUnavailable
	}
	component, err := current.routeComponent(route)
	if err == routeledger.ErrUnavailable {
		return workloadfence.WorkloadChange{}, workloadfence.ErrUnavailable
	}
	if err != nil || component.GetComponentId() != a.cfg.ComponentID {
		return workloadfence.WorkloadChange{}, workloadfence.ErrDenied
	}
	return workloadfence.WorkloadChange{Deactivate: true}, nil
}

func (a *Authority) retireChange(snapshot *ioriv1.SpecSnapshot) (workloadfence.WorkloadChange, error) {
	normalized, err := exactWorkloadDeclaration(snapshot)
	if err != nil {
		return workloadfence.WorkloadChange{}, err
	}
	if _, present := normalized.ComponentFingerprints[a.cfg.ComponentID]; present {
		return workloadfence.WorkloadChange{}, workloadfence.ErrDenied
	}
	return workloadfence.WorkloadChange{Retire: true, Replicas: 0}, nil
}

func exactWorkloadDeclaration(snapshot *ioriv1.SpecSnapshot) (spec.Normalized, error) {
	normalized, err := spec.NormalizeV1(snapshot.GetSpec(), snapshot.GetNormalizationVersion())
	if err != nil || normalized.Digest != snapshot.GetSpecDigest() || !proto.Equal(normalized.Spec, snapshot.GetSpec()) {
		return spec.Normalized{}, workloadfence.ErrUnavailable
	}
	fingerprints := snapshot.GetComponentFingerprints()
	if len(fingerprints) != len(normalized.Spec.Components) {
		return spec.Normalized{}, workloadfence.ErrUnavailable
	}
	for i, component := range normalized.Spec.Components {
		id := component.GetComponentId()
		if fingerprints[i].GetComponentId() != id || fingerprints[i].GetFingerprint() != normalized.ComponentFingerprints[id] {
			return spec.Normalized{}, workloadfence.ErrUnavailable
		}
	}
	return normalized, nil
}

func (a *Authority) freshTarget(ctx context.Context, action workloadfence.GateAction, key workloadfence.Key, pair workloadfence.Pair,
	controller string) (*ioriv1.ControllerTarget, []store.FenceTarget, error) {
	if a == nil || key != a.cfg.Key || controller != a.cfg.ControllerID {
		return nil, nil, workloadfence.ErrDenied
	}
	if (action != workloadfence.PrepareGate && action != workloadfence.OpenGate) ||
		pair.Generation < 1 || pair.Revision < 0 || !digestPattern.MatchString(pair.TargetsDigest) {
		return nil, nil, workloadfence.ErrInvalid
	}
	if home := a.cfg.ControllerHomeAccountID; home != "" {
		boundController, boundHome := a.cfg.Targets.BoundController()
		if boundController != controller || boundHome != home || pair.Generation != 1 || pair.Revision == 0 {
			return nil, nil, workloadfence.ErrDenied
		}
	}
	discovery := discoveryRead(ctx) && action == workloadfence.PrepareGate && a.cfg.ControllerHomeAccountID != ""
	target, err := a.cfg.Targets.GetTarget(ctx, key.Address.EnvironmentID)
	conflict := discovery && err == errDiscoveryConflict && target == nil && ctx.Err() == nil
	if conflict {
		// V20 changed while Iori was answering. Read the committed snapshot
		// once under the original discovery deadline, for comparison only.
		target, err = a.cfg.Targets.GetTarget(ctx, key.Address.EnvironmentID)
	}
	if err != nil || ctx.Err() != nil {
		switch status.Code(err) {
		case codes.PermissionDenied, codes.NotFound, codes.Unauthenticated:
			return nil, nil, workloadfence.ErrDenied
		default:
			return nil, nil, workloadfence.ErrUnavailable
		}
	}
	summary := target.GetTarget()
	address := summary.GetAddress()
	if summary == nil || address == nil || (store.Address{AccountID: address.GetAccountId(), ProjectID: address.GetProjectId(),
		ApplicationID: address.GetApplicationId(), EnvironmentID: address.GetEnvironmentId()}) != key.Address {
		return nil, nil, workloadfence.ErrUnavailable
	}
	if conflict || summary.GetGeneration() != pair.Generation || summary.GetRevision() != pair.Revision ||
		target.GetProtectedTargetsDigest() != pair.TargetsDigest || target.GetPlanState() != "usable" {
		// Only a successful GetTarget during installation discovery can
		// expose an advanced snapshot to the scheduler. This remains a
		// failed gate and cannot authorize the original read or any effect.
		if discovery && summary.GetMode() == "active" && summary.GetGeneration() == pair.Generation &&
			summary.GetRevision() > pair.Revision && target.GetCurrent().GetRevision() == summary.GetRevision() &&
			target.GetProtectedTargetsDigest() == pair.TargetsDigest && target.GetPlanState() == "usable" {
			return nil, nil, &discoverySlotAdvance{seen: proto.CloneOf(target)}
		}
		return nil, nil, workloadfence.ErrStale
	}
	if summary.GetMode() != "active" && !(action == workloadfence.PrepareGate && summary.GetMode() == "pending_barrier") {
		return nil, nil, workloadfence.ErrDenied
	}

	current := target.GetCurrent()
	if (pair.Revision == 0 && (summary.Revision != nil || current != nil)) ||
		(pair.Revision > 0 && (summary.Revision == nil || current.GetRevision() != pair.Revision || current.GetSpec() == nil ||
			!digestPattern.MatchString(current.GetSpecDigest()))) {
		return nil, nil, workloadfence.ErrUnavailable
	}
	if len(target.GetProtectedTargets()) > store.MaxFenceTargets {
		return nil, nil, workloadfence.ErrUnavailable
	}
	inventory := make([]store.FenceTarget, 0, len(target.GetProtectedTargets()))
	for _, item := range target.GetProtectedTargets() {
		inventory = append(inventory, store.FenceTarget{Kind: item.GetKind(), TargetID: item.GetTargetId()})
	}
	inventory, digest, valid := store.CanonicalFenceTargets(inventory)
	if !valid || digest != pair.TargetsDigest || !slices.Contains(inventory, store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}) {
		return nil, nil, workloadfence.ErrUnavailable
	}
	if a.cfg.ControllerHomeAccountID != "" {
		components := current.GetSpec().GetComponents()
		if len(inventory) != 1 || len(components) != 1 || components[0].GetComponentId() != a.cfg.ComponentID ||
			components[0].GetRoute() != nil || (components[0].GetKind() != "web" && components[0].GetKind() != "worker") {
			return nil, nil, workloadfence.ErrDenied
		}
	}
	return target, inventory, nil
}
