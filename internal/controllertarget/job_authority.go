// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"errors"
	"slices"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// JobFenceReader reads the exact owner's WAL-confirmed interval of closure.
type JobFenceReader interface {
	ReadClosedFence(context.Context, jobledger.Gate) (jobledger.ClosedFence, error)
}

// JobPlanReader loads the approved render using the installed renderer's
// authority. It must have no effects in Kubernetes.
type JobPlanReader interface {
	ReadJobPlan(context.Context, JobPlanQuery) (*ApprovedJobPlan, error)
}

type JobPlanQuery struct {
	Gate             jobledger.Gate
	Key              jobledger.Key
	DefinitionDigest string
	ProtectedTargets []store.FenceTarget
	Current          *ioriv1.SpecSnapshot
}

type ApprovedJobPlan struct {
	Gate             jobledger.Gate
	Key              jobledger.Key
	DefinitionDigest string
	Plan             jobledger.Plan
}

type JobAuthorityConfig struct {
	Scope        jobledger.Scope
	ControllerID string
	ClusterID    string
	NamespaceUID string
	Targets      TargetReader         // Bound to the controller's mTLS and Kaname credentials.
	Barrier      *fenceproof.Verifier // Required for opening the gate.
	ClosedFences JobFenceReader       // The installed Job journal for this target.
	Plans        JobPlanReader        // Required for rendering a Job.
}

// JobAuthority binds Job effect authorization to one installed owner scope,
// one controller credential, and one physical namespace.
type JobAuthority struct{ cfg JobAuthorityConfig }

var _ jobledger.Authority = (*JobAuthority)(nil)

func NewJobAuthority(cfg JobAuthorityConfig) (*JobAuthority, error) {
	address := cfg.Scope.Address
	if cfg.Targets == nil || !subjectPattern.MatchString(cfg.ControllerID) ||
		!subjectPattern.MatchString(cfg.ClusterID) || !subjectPattern.MatchString(cfg.NamespaceUID) ||
		!subjectPattern.MatchString(cfg.Scope.InstallationID) || !subjectPattern.MatchString(cfg.Scope.OwnerID) ||
		!subjectPattern.MatchString(cfg.Scope.TargetID) || !componentPattern.MatchString(address.AccountID) ||
		!subjectPattern.MatchString(address.ProjectID) || !subjectPattern.MatchString(address.ApplicationID) ||
		!subjectPattern.MatchString(address.EnvironmentID) {
		return nil, jobledger.ErrInvalid
	}
	controller, account := cfg.Targets.BoundController()
	if controller != cfg.ControllerID || account != address.AccountID {
		return nil, jobledger.ErrInvalid
	}
	return &JobAuthority{cfg: cfg}, nil
}

func (a *JobAuthority) AuthorizeGate(ctx context.Context, action jobledger.Action, gate jobledger.Gate) error {
	preparing := action == jobledger.CloseGate || action == jobledger.SealRun
	if gate.Open || (!preparing && action != jobledger.ReadOpenGate) {
		return jobledger.ErrInvalid
	}
	_, err := a.freshJobTarget(ctx, gate, preparing)
	return err
}

// ReadFenceTransition verifies the exact fence attempt against authenticated
// GetTarget. Only a bound pending policy transition permits a v2 attestation.
func (a *JobAuthority) ReadFenceTransition(ctx context.Context, gate jobledger.Gate) (*fenceproof.TransitionIntent, error) {
	if gate.Open {
		return nil, jobledger.ErrInvalid
	}
	target, err := a.freshJobTarget(ctx, gate, true)
	if err != nil {
		return nil, err
	}
	intent, err := pendingTransition(target.ControllerTarget, gate.Scope.InstallationID, gate.Scope.Address, gate.ControllerID)
	if err != nil {
		return nil, jobledger.ErrDenied
	}
	return intent, nil
}

func (a *JobAuthority) AuthorizeRun(ctx context.Context, gate jobledger.Gate, key jobledger.Key, definition string) error {
	_, _, _, err := a.jobDefinition(ctx, gate, key, definition)
	return err
}

func (a *JobAuthority) AuthorizeDispatch(ctx context.Context, admission jobledger.BaseAdmission, key jobledger.Key, definition string) error {
	_, _, policy, err := a.jobDefinition(ctx, admission.Gate, key, definition)
	if err != nil {
		return err
	}
	return confirmJobBaseAdmission(admission, policy)
}

// ReadJobDefinition resolves the current declaration for an independent plan
// producer. It uses the same assignment and fingerprint checks as Job Start.
func (a *JobAuthority) ReadJobDefinition(ctx context.Context, gate jobledger.Gate, key jobledger.Key, definition string) (JobPlanQuery, error) {
	query, _, _, err := a.jobDefinition(ctx, gate, key, definition)
	return query, err
}

// ReadCurrentJobDefinition selects the Job run in the active Iori declaration.
// The caller independently confirms the journal's open gate before delivery.
func (a *JobAuthority) ReadCurrentJobDefinition(ctx context.Context, component string) (JobPlanQuery, error) {
	if a == nil || a.cfg.Targets == nil || ctx == nil || !componentPattern.MatchString(component) {
		return JobPlanQuery{}, jobledger.ErrInvalid
	}
	target, err := a.readJobTarget(ctx)
	if err != nil {
		return JobPlanQuery{}, err
	}
	summary := target.GetTarget()
	pair := jobledger.Pair{Generation: summary.GetGeneration(), Revision: summary.GetRevision(), TargetsDigest: target.GetProtectedTargetsDigest()}
	gate := jobledger.Gate{Scope: a.cfg.Scope, ControllerID: a.cfg.ControllerID, Pair: pair, Open: true}
	if pair.Generation < 1 || pair.Revision < 0 || !digestPattern.MatchString(pair.TargetsDigest) {
		return JobPlanQuery{}, jobledger.ErrUnavailable
	}
	current, inventory, err := verifyJobTarget(target, gate, false)
	if err != nil {
		return JobPlanQuery{}, err
	}
	if current == nil {
		return JobPlanQuery{}, jobledger.ErrDenied
	}
	query, _, err := selectJobDefinition(gate, component, current, inventory)
	return query, err
}

func (a *JobAuthority) Plan(ctx context.Context, gate jobledger.Gate, key jobledger.Key, definition string) (jobledger.Plan, jobledger.BaseAdmission, error) {
	query, imageDigest, policy, err := a.jobDefinition(ctx, gate, key, definition)
	if err != nil {
		return jobledger.Plan{}, jobledger.BaseAdmission{}, err
	}
	admission, err := jobBaseAdmission(gate, policy)
	if err != nil {
		return jobledger.Plan{}, jobledger.BaseAdmission{}, err
	}
	if a.cfg.Plans == nil {
		return jobledger.Plan{}, jobledger.BaseAdmission{}, jobledger.ErrUnavailable
	}
	current := query.Current
	query.Current = proto.CloneOf(current)
	approved, err := a.cfg.Plans.ReadJobPlan(ctx, query)
	if errors.Is(err, jobledger.ErrDenied) && ctx.Err() == nil {
		return jobledger.Plan{}, jobledger.BaseAdmission{}, jobledger.ErrDenied
	}
	if err != nil || ctx.Err() != nil || approved == nil ||
		approved.Gate != gate || approved.Key != key || approved.DefinitionDigest != definition {
		return jobledger.Plan{}, jobledger.BaseAdmission{}, jobledger.ErrUnavailable
	}
	plan := approved.Plan
	if plan.Slot.ClusterID != a.cfg.ClusterID || plan.Slot.Namespace != a.cfg.Scope.Address.AccountID ||
		plan.Slot.NamespaceUID != a.cfg.NamespaceUID || (plan.Slot.Name != "" && plan.Slot.Name != jobledger.JobName(key)) ||
		plan.ImageDigest != imageDigest || len(plan.PodTemplate) == 0 {
		return jobledger.Plan{}, jobledger.BaseAdmission{}, jobledger.ErrUnavailable
	}
	readback, err := a.freshJobTarget(ctx, gate, false)
	if err != nil {
		return jobledger.Plan{}, jobledger.BaseAdmission{}, err
	}
	if err := confirmJobBaseAdmission(admission, readback.GetTrustedBuildState()); err != nil {
		return jobledger.Plan{}, jobledger.BaseAdmission{}, err
	}
	if !proto.Equal(readback.current, current) {
		return jobledger.Plan{}, jobledger.BaseAdmission{}, jobledger.ErrUnavailable
	}
	plan.PodTemplate = slices.Clone(plan.PodTemplate)
	return plan, admission, nil
}

func (a *JobAuthority) jobDefinition(ctx context.Context, gate jobledger.Gate, key jobledger.Key, definition string) (JobPlanQuery, string, *ioriv1.TrustedBuildState, error) {
	if !gate.Open || key.InstallationID != gate.Scope.InstallationID || key.Address != gate.Scope.Address {
		return JobPlanQuery{}, "", nil, jobledger.ErrDenied
	}
	if gate.Pair.Revision < 1 || !componentPattern.MatchString(key.ComponentID) ||
		!subjectPattern.MatchString(key.RunKey) || !digestPattern.MatchString(definition) {
		return JobPlanQuery{}, "", nil, jobledger.ErrInvalid
	}
	target, err := a.freshJobTarget(ctx, gate, false)
	if err != nil {
		return JobPlanQuery{}, "", nil, err
	}
	query, digest, err := selectJobDefinition(gate, key.ComponentID, target.current, target.inventory)
	if err != nil {
		return JobPlanQuery{}, "", nil, err
	}
	if query.Key != key {
		return JobPlanQuery{}, "", nil, jobledger.ErrDenied
	}
	if query.DefinitionDigest != definition {
		return JobPlanQuery{}, "", nil, jobledger.ErrConflict
	}
	return query, digest, target.GetTrustedBuildState(), nil
}

func selectJobDefinition(gate jobledger.Gate, componentID string, current *ioriv1.SpecSnapshot, inventory []store.FenceTarget) (JobPlanQuery, string, error) {
	normalized, err := spec.NormalizeV1(current.GetSpec(), current.GetNormalizationVersion())
	if err != nil || normalized.Digest != current.GetSpecDigest() || !proto.Equal(normalized.Spec, current.GetSpec()) {
		return JobPlanQuery{}, "", jobledger.ErrUnavailable
	}
	fingerprints := current.GetComponentFingerprints()
	if len(fingerprints) != len(normalized.Spec.Components) {
		return JobPlanQuery{}, "", jobledger.ErrUnavailable
	}
	var selected *ioriv1.ComponentSpec
	for i, component := range normalized.Spec.Components {
		id := component.GetComponentId()
		if fingerprints[i].GetComponentId() != id || fingerprints[i].GetFingerprint() != normalized.ComponentFingerprints[id] {
			return JobPlanQuery{}, "", jobledger.ErrUnavailable
		}
		if id == componentID {
			selected = component
		}
	}
	if selected.GetKind() != "job" || !subjectPattern.MatchString(selected.GetRunKey()) {
		return JobPlanQuery{}, "", jobledger.ErrDenied
	}
	image, err := spec.ParseImage(selected.GetImage())
	if err != nil {
		return JobPlanQuery{}, "", jobledger.ErrUnavailable
	}
	key := jobledger.Key{InstallationID: gate.Scope.InstallationID, Address: gate.Scope.Address,
		ComponentID: componentID, RunKey: selected.GetRunKey()}
	definition := normalized.ComponentFingerprints[componentID]
	return JobPlanQuery{Gate: gate, Key: key, DefinitionDigest: definition, ProtectedTargets: inventory, Current: current}, image.Digest, nil
}

type verifiedJobTarget struct {
	*ioriv1.ControllerTarget
	current   *ioriv1.SpecSnapshot
	inventory []store.FenceTarget
}

func confirmJobBaseAdmission(previous jobledger.BaseAdmission, policy *ioriv1.TrustedBuildState) error {
	fresh, err := jobBaseAdmission(previous.Gate, policy)
	if err != nil {
		return err
	}
	if fresh != previous {
		return jobledger.ErrStale
	}
	return nil
}

func jobBaseAdmission(gate jobledger.Gate, state *ioriv1.TrustedBuildState) (jobledger.BaseAdmission, error) {
	if state.GetTransition() != nil || state.GetTransitionOpen() {
		return jobledger.BaseAdmission{}, jobledger.ErrDenied
	}
	switch state.GetMode() {
	case "closed", "trusted":
		return jobledger.BaseAdmission{}, jobledger.ErrDenied
	case "base":
		if state.GetAssignmentGeneration() != gate.Pair.Generation || state.GetGeneration() < 0 ||
			state.GetPolicyId() != "" || state.GetPolicyRevision() != "" || state.GetPolicyDigest() != "" {
			return jobledger.BaseAdmission{}, jobledger.ErrUnavailable
		}
		return jobledger.BaseAdmission{Gate: gate, PolicyGeneration: state.GetGeneration()}, nil
	default:
		return jobledger.BaseAdmission{}, jobledger.ErrUnavailable
	}
}

func (a *JobAuthority) freshJobTarget(ctx context.Context, gate jobledger.Gate, preparing bool) (verifiedJobTarget, error) {
	if a == nil || a.cfg.Targets == nil || gate.Scope != a.cfg.Scope || gate.ControllerID != a.cfg.ControllerID {
		return verifiedJobTarget{}, jobledger.ErrDenied
	}
	pair := gate.Pair
	if pair.Generation < 1 || pair.Revision < 0 || !digestPattern.MatchString(pair.TargetsDigest) {
		return verifiedJobTarget{}, jobledger.ErrInvalid
	}
	target, err := a.readJobTarget(ctx)
	if err != nil {
		return verifiedJobTarget{}, err
	}
	current, inventory, err := verifyJobTarget(target, gate, preparing)
	if err != nil {
		return verifiedJobTarget{}, err
	}
	return verifiedJobTarget{ControllerTarget: target, current: current, inventory: inventory}, nil
}

func (a *JobAuthority) readJobTarget(ctx context.Context) (*ioriv1.ControllerTarget, error) {
	controller, account := a.cfg.Targets.BoundController()
	if controller != a.cfg.ControllerID || account != a.cfg.Scope.Address.AccountID {
		return nil, jobledger.ErrDenied
	}
	target, err := a.cfg.Targets.GetTarget(ctx, a.cfg.Scope.Address.EnvironmentID)
	if ctx.Err() != nil {
		return nil, jobledger.ErrUnavailable
	}
	if err != nil {
		switch status.Code(err) {
		case codes.PermissionDenied, codes.NotFound, codes.Unauthenticated:
			return nil, jobledger.ErrDenied
		default:
			return nil, jobledger.ErrUnavailable
		}
	}
	return target, nil
}

func verifyJobTarget(target *ioriv1.ControllerTarget, gate jobledger.Gate, preparing bool) (*ioriv1.SpecSnapshot, []store.FenceTarget, error) {
	pair := gate.Pair
	summary := target.GetTarget()
	address := summary.GetAddress()
	if address == nil || (store.Address{AccountID: address.GetAccountId(), ProjectID: address.GetProjectId(),
		ApplicationID: address.GetApplicationId(), EnvironmentID: address.GetEnvironmentId()}) != gate.Scope.Address {
		return nil, nil, jobledger.ErrUnavailable
	}
	if summary.GetGeneration() != pair.Generation || summary.GetRevision() != pair.Revision ||
		target.GetProtectedTargetsDigest() != pair.TargetsDigest {
		return nil, nil, jobledger.ErrStale
	}
	if summary.GetMode() != "active" && !(preparing && summary.GetMode() == "pending_barrier") {
		return nil, nil, jobledger.ErrDenied
	}
	switch target.GetPlanState() {
	case "usable":
	case "outdated":
		// The exact pinned owner can close an old channel while a replacement
		// inventory is still required before admitting work.
		if !preparing {
			return nil, nil, jobledger.ErrStale
		}
	default:
		return nil, nil, jobledger.ErrUnavailable
	}

	current := target.GetCurrent()
	if (pair.Revision == 0 && (summary.Revision != nil || current != nil)) ||
		(pair.Revision > 0 && (summary.Revision == nil || current.GetRevision() != pair.Revision ||
			current.GetSpec() == nil || !digestPattern.MatchString(current.GetSpecDigest()))) {
		return nil, nil, jobledger.ErrUnavailable
	}
	if len(target.GetProtectedTargets()) > store.MaxFenceTargets {
		return nil, nil, jobledger.ErrUnavailable
	}
	inventory := make([]store.FenceTarget, 0, len(target.GetProtectedTargets()))
	for _, item := range target.GetProtectedTargets() {
		inventory = append(inventory, store.FenceTarget{Kind: item.GetKind(), TargetID: item.GetTargetId()})
	}
	canonical, digest, valid := store.CanonicalFenceTargets(inventory)
	if !valid || digest != pair.TargetsDigest || !slices.Equal(canonical, inventory) ||
		!slices.Contains(canonical, store.FenceTarget{Kind: "jobs", TargetID: gate.Scope.TargetID}) {
		return nil, nil, jobledger.ErrUnavailable
	}
	return current, canonical, nil
}
