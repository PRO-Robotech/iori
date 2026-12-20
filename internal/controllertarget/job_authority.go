// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jobadmission"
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
	// Federation is read by the installation authority. It is never supplied
	// by the plan publisher or used as a credential.
	Federation *ioriv1.LiveWorkloadIdentity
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
	// Installation placements authenticate the controller's foreign home, while
	// limiting it to the accepted Job component of its one-target assignment.
	ControllerHomeAccountID string
	InitialJobComponent     string
	ClusterID               string
	NamespaceUID            string
	Targets                 TargetReader         // Bound to the controller's mTLS and Kaname credentials.
	Barrier                 *fenceproof.Verifier // Required for opening the gate.
	TransitionBarrier       *fenceproof.TransitionVerifier
	TrustedImages           JobTrustedImageChecker
	ClosedFences            JobFenceReader // The installed Job journal for this target.
	Plans                   JobPlanReader  // Required for rendering a Job.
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
	if home := cfg.ControllerHomeAccountID; home != "" {
		if !subjectPattern.MatchString(home) || home == address.AccountID || !componentPattern.MatchString(cfg.InitialJobComponent) {
			return nil, jobledger.ErrInvalid
		}
	} else if cfg.InitialJobComponent != "" {
		return nil, jobledger.ErrInvalid
	}
	if !cfg.matchesController() {
		return nil, jobledger.ErrInvalid
	}
	return &JobAuthority{cfg: cfg}, nil
}

func (cfg JobAuthorityConfig) matchesController() bool {
	home := cfg.ControllerHomeAccountID
	if home == "" {
		home = cfg.Scope.Address.AccountID
	}
	controller, account := cfg.Targets.BoundController()
	return controller == cfg.ControllerID && account == home
}

func (a *JobAuthority) AuthorizeGate(ctx context.Context, action jobledger.Action, gate jobledger.Gate) error {
	preparing := action == jobledger.CloseGate || action == jobledger.SealRun
	if gate.Open || (!preparing && action != jobledger.ReadOpenGate) {
		return jobledger.ErrInvalid
	}
	_, err := a.freshJobTarget(ctx, gate, preparing)
	return err
}

// ReadOpenActivation returns the authenticated pin for the exact active gate.
// The caller compares it to the opening already committed by the Job journal.
func (a *JobAuthority) ReadOpenActivation(ctx context.Context, gate jobledger.Gate) (string, error) {
	if !gate.Open {
		return "", jobledger.ErrInvalid
	}
	target, err := a.freshJobTarget(ctx, gate, false)
	if err != nil {
		return "", err
	}
	return jobActivationDigest(gate, target)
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
	_, _, target, err := a.jobDefinition(ctx, gate, key, definition)
	if err != nil {
		return err
	}
	return a.requireCurrentJobFederation(target.ControllerTarget)
}

func (a *JobAuthority) AuthorizeDispatch(ctx context.Context, admission jobledger.PolicyAdmission, key jobledger.Key, definition string) error {
	_, _, target, err := a.jobDefinition(ctx, admission.Gate, key, definition)
	if err != nil {
		return err
	}
	if err := a.requireCurrentJobFederation(target.ControllerTarget); err != nil {
		return err
	}
	if !admission.Fresh(time.Now()) {
		return jobledger.ErrStale
	}
	if target.GetTrustedBuildState().GetTransition() != nil && a.cfg.TransitionBarrier == nil {
		return jobledger.ErrDenied
	}
	return a.confirmJobDispatchAdmission(admission, target)
}

// ReadJobDefinition resolves the current declaration for an independent plan
// producer. It uses the same assignment and fingerprint checks as Job Start.
func (a *JobAuthority) ReadJobDefinition(ctx context.Context, gate jobledger.Gate, key jobledger.Key, definition string) (JobPlanQuery, error) {
	query, _, target, err := a.jobDefinition(ctx, gate, key, definition)
	if err != nil {
		return JobPlanQuery{}, err
	}
	if err := a.requireCurrentJobFederation(target.ControllerTarget); err != nil {
		return JobPlanQuery{}, err
	}
	if a.cfg.InitialJobComponent != "" {
		query.Federation = proto.CloneOf(target.GetLiveWorkloadIdentity())
	}
	return query, nil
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
	return currentJobDefinition(target, a.cfg.Scope, a.cfg.ControllerID, a.cfg.ClusterID, component, a.cfg.InitialJobComponent != "")
}

// InstalledJobDefinition verifies a target obtained from the installed assignment
// authority. It derives only a declaration. It cannot open a gate or admit a Pod,
// and it needs no Kubernetes credentials or physical namespace identity.
func InstalledJobDefinition(target *ioriv1.ControllerTarget, scope jobledger.Scope, controller, cluster, audience string) (JobPlanQuery, error) {
	components := target.GetCurrent().GetSpec().GetComponents()
	if !subjectPattern.MatchString(scope.InstallationID) || !subjectPattern.MatchString(scope.OwnerID) ||
		!subjectPattern.MatchString(scope.TargetID) || !subjectPattern.MatchString(controller) || !subjectPattern.MatchString(cluster) ||
		!componentPattern.MatchString(scope.Address.AccountID) || !subjectPattern.MatchString(scope.Address.ProjectID) ||
		!subjectPattern.MatchString(scope.Address.ApplicationID) || !subjectPattern.MatchString(scope.Address.EnvironmentID) ||
		len(components) != 1 || !componentPattern.MatchString(components[0].GetComponentId()) ||
		!matchesInitialJobTarget(components[0].GetComponentId(), scope.TargetID, target) ||
		audience == "" || target.GetLiveWorkloadIdentity().GetAudience() != audience {
		return JobPlanQuery{}, jobledger.ErrDenied
	}
	return currentJobDefinition(target, scope, controller, cluster, components[0].GetComponentId(), true)
}

func currentJobDefinition(target *ioriv1.ControllerTarget, scope jobledger.Scope, controller, cluster, component string, installed bool) (JobPlanQuery, error) {
	summary := target.GetTarget()
	pair := jobledger.Pair{Generation: summary.GetGeneration(), Revision: summary.GetRevision(), TargetsDigest: target.GetProtectedTargetsDigest()}
	gate := jobledger.Gate{Scope: scope, ControllerID: controller, Pair: pair, Open: true}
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
	if err := requireJobFederation(target, cluster, installed); err != nil {
		return JobPlanQuery{}, err
	}
	query, _, err := selectJobDefinition(gate, component, current, inventory)
	if err == nil && installed {
		query.Federation = proto.CloneOf(target.GetLiveWorkloadIdentity())
	}
	return query, err
}

func (a *JobAuthority) Plan(ctx context.Context, gate jobledger.Gate, key jobledger.Key, definition string) (jobledger.Plan, jobledger.PolicyAdmission, error) {
	query, imageDigest, target, err := a.jobDefinition(ctx, gate, key, definition)
	if err != nil {
		return jobledger.Plan{}, jobledger.PolicyAdmission{}, err
	}
	if err := a.requireCurrentJobFederation(target.ControllerTarget); err != nil {
		return jobledger.Plan{}, jobledger.PolicyAdmission{}, err
	}
	policy := target.GetTrustedBuildState()
	if policy.GetTransition() != nil && a.cfg.TransitionBarrier == nil {
		return jobledger.Plan{}, jobledger.PolicyAdmission{}, jobledger.ErrDenied
	}
	admission, err := a.jobPolicyAdmission(gate, policy)
	if err != nil {
		return jobledger.Plan{}, jobledger.PolicyAdmission{}, err
	}
	admission.ActivationBundleDigest, err = jobActivationDigest(gate, target)
	if err != nil {
		return jobledger.Plan{}, jobledger.PolicyAdmission{}, err
	}
	if a.cfg.Plans == nil {
		return jobledger.Plan{}, jobledger.PolicyAdmission{}, jobledger.ErrUnavailable
	}
	current := query.Current
	query.Current = proto.CloneOf(current)
	approved, err := a.cfg.Plans.ReadJobPlan(ctx, query)
	if errors.Is(err, jobledger.ErrDenied) && ctx.Err() == nil {
		return jobledger.Plan{}, jobledger.PolicyAdmission{}, jobledger.ErrDenied
	}
	if err != nil || ctx.Err() != nil || approved == nil ||
		approved.Gate != gate || approved.Key != key || approved.DefinitionDigest != definition {
		return jobledger.Plan{}, jobledger.PolicyAdmission{}, jobledger.ErrUnavailable
	}
	plan := approved.Plan
	if plan.Slot.ClusterID != a.cfg.ClusterID || plan.Slot.Namespace != a.cfg.Scope.Address.AccountID ||
		plan.Slot.NamespaceUID != a.cfg.NamespaceUID || (plan.Slot.Name != "" && plan.Slot.Name != jobledger.JobName(key)) ||
		plan.ImageDigest != imageDigest || len(plan.PodTemplate) == 0 {
		return jobledger.Plan{}, jobledger.PolicyAdmission{}, jobledger.ErrUnavailable
	}
	if a.cfg.InitialJobComponent != "" || admission.Trusted() || admission.ActivationBundleDigest != "" {
		launch, ok := jobadmission.ReadProtectedTemplate(plan.PodTemplate, gate.Scope.Address.ApplicationID)
		if !ok || launch.Generation != strconv.FormatInt(gate.Pair.Generation, 10) || launch.Revision != strconv.FormatInt(gate.Pair.Revision, 10) {
			return jobledger.Plan{}, jobledger.PolicyAdmission{}, jobledger.ErrDenied
		}
		if admission.Trusted() {
			policy = proto.CloneOf(policy)
			until, err := a.checkTrustedJobImage(ctx, key, current, policy, launch.Image)
			if err != nil {
				return jobledger.Plan{}, jobledger.PolicyAdmission{}, err
			}
			admission.ManifestDigest, admission.UsableUntil = launch.Image.Digest, until
		}
	}
	readback, err := a.freshJobTarget(ctx, gate, false)
	if err != nil {
		return jobledger.Plan{}, jobledger.PolicyAdmission{}, err
	}
	if err := a.confirmJobDispatchAdmission(admission, readback); err != nil {
		return jobledger.Plan{}, jobledger.PolicyAdmission{}, err
	}
	if admission.Trusted() && (!proto.Equal(policy, readback.GetTrustedBuildState()) || !admission.Fresh(time.Now())) {
		return jobledger.Plan{}, jobledger.PolicyAdmission{}, jobledger.ErrStale
	}
	if !proto.Equal(readback.current, current) {
		return jobledger.Plan{}, jobledger.PolicyAdmission{}, jobledger.ErrUnavailable
	}
	if err := a.requireCurrentJobFederation(readback.ControllerTarget); err != nil {
		return jobledger.Plan{}, jobledger.PolicyAdmission{}, err
	}
	if a.cfg.InitialJobComponent != "" && !proto.Equal(target.GetLiveWorkloadIdentity(), readback.GetLiveWorkloadIdentity()) {
		return jobledger.Plan{}, jobledger.PolicyAdmission{}, jobledger.ErrStale
	}
	plan.PodTemplate = slices.Clone(plan.PodTemplate)
	return plan, admission, nil
}

func (a *JobAuthority) jobDefinition(ctx context.Context, gate jobledger.Gate, key jobledger.Key, definition string) (JobPlanQuery, string, verifiedJobTarget, error) {
	if !gate.Open || key.InstallationID != gate.Scope.InstallationID || key.Address != gate.Scope.Address {
		return JobPlanQuery{}, "", verifiedJobTarget{}, jobledger.ErrDenied
	}
	if gate.Pair.Revision < 1 || !componentPattern.MatchString(key.ComponentID) ||
		!subjectPattern.MatchString(key.RunKey) || !digestPattern.MatchString(definition) {
		return JobPlanQuery{}, "", verifiedJobTarget{}, jobledger.ErrInvalid
	}
	target, err := a.freshJobTarget(ctx, gate, false)
	if err != nil {
		return JobPlanQuery{}, "", verifiedJobTarget{}, err
	}
	query, digest, err := selectJobDefinition(gate, key.ComponentID, target.current, target.inventory)
	if err != nil {
		return JobPlanQuery{}, "", verifiedJobTarget{}, err
	}
	if query.Key != key {
		return JobPlanQuery{}, "", verifiedJobTarget{}, jobledger.ErrDenied
	}
	if query.DefinitionDigest != definition {
		return JobPlanQuery{}, "", verifiedJobTarget{}, jobledger.ErrConflict
	}
	return query, digest, target, nil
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

func (a *JobAuthority) confirmJobPolicyAdmission(previous jobledger.PolicyAdmission, policy *ioriv1.TrustedBuildState) error {
	fresh, err := a.jobPolicyAdmission(previous.Gate, policy)
	if err != nil {
		return err
	}
	if fresh.PolicyGeneration != previous.PolicyGeneration || fresh.PolicyID != previous.PolicyID ||
		fresh.PolicyRevision != previous.PolicyRevision || fresh.PolicyDigest != previous.PolicyDigest {
		return jobledger.ErrStale
	}
	return nil
}

func (a *JobAuthority) jobPolicyAdmission(gate jobledger.Gate, state *ioriv1.TrustedBuildState) (jobledger.PolicyAdmission, error) {
	if state.GetMode() == "closed" || state.GetTransitionOpen() {
		return jobledger.PolicyAdmission{}, jobledger.ErrDenied
	}
	if state == nil || state.GetAssignmentGeneration() != gate.Pair.Generation || state.GetGeneration() < 0 ||
		len(state.ProtoReflect().GetUnknown()) != 0 {
		return jobledger.PolicyAdmission{}, jobledger.ErrUnavailable
	}
	admission := jobledger.PolicyAdmission{Gate: gate, PolicyGeneration: state.GetGeneration()}
	switch state.GetMode() {
	case "trusted":
		if a.cfg.TrustedImages == nil {
			return jobledger.PolicyAdmission{}, jobledger.ErrDenied
		}
		if state.TransitionOpen == nil || state.GetGeneration() == 0 || !jobPolicyPattern.MatchString(state.GetPolicyId()) ||
			!jobPolicyPattern.MatchString(state.GetPolicyRevision()) || !digestPattern.MatchString(state.GetPolicyDigest()) ||
			len(state.GetRequiredPlatforms()) == 0 {
			return jobledger.PolicyAdmission{}, jobledger.ErrUnavailable
		}
		admission.PolicyID, admission.PolicyRevision, admission.PolicyDigest = state.GetPolicyId(), state.GetPolicyRevision(), state.GetPolicyDigest()
	case "base":
		if state.GetPolicyId() != "" || state.GetPolicyRevision() != "" || state.GetPolicyDigest() != "" {
			return jobledger.PolicyAdmission{}, jobledger.ErrUnavailable
		}
	default:
		return jobledger.PolicyAdmission{}, jobledger.ErrUnavailable
	}
	return admission, nil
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
	if !a.cfg.matchesController() {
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
	if component := a.cfg.InitialJobComponent; component != "" {
		if !a.cfg.matchesController() || !matchesInitialJobTarget(component, a.cfg.Scope.TargetID, target) {
			return nil, jobledger.ErrDenied
		}
	}
	return target, nil
}

func matchesInitialJobTarget(componentID, targetID string, target *ioriv1.ControllerTarget) bool {
	summary := target.GetTarget()
	saved := target.GetCurrent()
	components := saved.GetSpec().GetComponents()
	inventory := target.GetProtectedTargets()
	return summary.GetGeneration() == 1 && summary.GetRevision() > 0 &&
		len(inventory) == 1 && inventory[0].GetKind() == "jobs" && inventory[0].GetTargetId() == targetID &&
		len(components) == 1 && components[0].GetComponentId() == componentID && components[0].GetKind() == "job" &&
		len(saved.GetSpec().GetDatabaseRequests()) == 0 && !target.GetMoreWorkloadRetirements() &&
		len(target.GetRouteRetirements()) == 0 && len(target.GetWorkloadRetirements()) == 0
}

func (a *JobAuthority) requireCurrentJobFederation(target *ioriv1.ControllerTarget) error {
	return requireJobFederation(target, a.cfg.ClusterID, a.cfg.InitialJobComponent != "")
}

func requireJobFederation(target *ioriv1.ControllerTarget, cluster string, installed bool) error {
	if !installed {
		return nil
	}
	identity := target.GetLiveWorkloadIdentity()
	expires := identity.GetExpiresAt()
	if identity == nil || len(identity.ProtoReflect().GetUnknown()) != 0 || identity.GetClusterId() != cluster || identity.GetAudience() == "" ||
		!ids.IsValid(identity.GetServiceAccountId(), "sva") || !ids.IsValid(identity.GetClientId(), "soc") || expires == nil ||
		len(expires.ProtoReflect().GetUnknown()) != 0 || expires.CheckValid() != nil || !time.Now().Before(expires.AsTime()) {
		return jobledger.ErrUnavailable
	}
	return nil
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
