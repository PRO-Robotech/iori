// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"strconv"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type managedHTTPSAuthority struct {
	profile kubeobserve.ManagedHTTPSProfile
	lookup  *assignmentDeploymentApproval
}

type managedHTTPSSelection struct {
	selection directDeploymentSelection
	plan      *kubeobserve.ManagedHTTPSRoute
	policy    *ioriv1.TrustedBuildState
	issuer    *ioriv1.ManagedHTTPSIssuerStatus
}

func (a *managedHTTPSAuthority) admittedRoute(ctx context.Context, attempt kubeobserve.ManagedHTTPSCreateAttempt) (*kubeobserve.ManagedHTTPSRoute, error) {
	if !attempt.Valid() || attempt.InstallationID != a.profile.InstallationID || attempt.ClusterID != a.profile.ClusterID {
		return nil, workloadfence.ErrDenied
	}
	address := kubeobserve.RouteReferenceAddress{AccountID: attempt.AccountID, ProjectID: attempt.ProjectID,
		ApplicationID: attempt.ApplicationID, EnvironmentID: attempt.EnvironmentID}
	return a.resolveAdmission(ctx, address, attempt.ComponentID, attempt.NamespaceUID, attempt.DeploymentUID, attempt.Revision)
}

func (a *managedHTTPSAuthority) admittedUpdate(ctx context.Context, attempt kubeobserve.ManagedHTTPSUpdateAttempt) (*kubeobserve.ManagedHTTPSRoute, error) {
	if !attempt.Valid() || attempt.InstallationID != a.profile.InstallationID || attempt.ClusterID != a.profile.ClusterID {
		return nil, workloadfence.ErrDenied
	}
	return a.resolveAdmission(ctx, attempt.Address, attempt.ComponentID, attempt.NamespaceUID, attempt.DeploymentUID, attempt.Revision)
}

func (a *managedHTTPSAuthority) resolveAdmission(ctx context.Context, address kubeobserve.RouteReferenceAddress,
	component, namespaceUID, deploymentUID string, revision kubeobserve.ManagedHTTPSRevision,
) (*kubeobserve.ManagedHTTPSRoute, error) {
	scope := ownercontrol.Scope{InstallationID: a.lookup.key.InstallationID, ControllerID: a.lookup.controller, Target: a.lookup.target,
		Address: fenceproof.Address(address)}
	// Admission has a separate deadline for the dispatched request.
	ctx = controllertarget.WithManagedHTTPSReadRetries(ctx, address.EnvironmentID)
	bound, err := a.resolve(ctx, scope, component, revision)
	if err != nil {
		return nil, err
	}
	native := bound.selection.native.Object
	if native.UID != deploymentUID || native.NamespaceUID != namespaceUID || native.Namespace != address.AccountID {
		return nil, workloadfence.ErrStale
	}
	return bound.plan, nil
}

type managedHTTPSSelectionRequest struct {
	address store.Address
	pair    workloadfence.Pair
	query   launchadmission.DirectDeploymentApprovalQuery
}

func (a *managedHTTPSAuthority) selectionRequest(ctx context.Context, scope ownercontrol.Scope, component string,
	version kubeobserve.ManagedHTTPSRevision,
) (managedHTTPSSelectionRequest, error) {
	lookup := a.lookup
	if ctx == nil || ctx.Err() != nil || scope.InstallationID != lookup.key.InstallationID || scope.ControllerID != lookup.controller ||
		scope.Target != lookup.target || component != lookup.component || version.Generation <= 0 || version.Revision <= 0 {
		return managedHTTPSSelectionRequest{}, workloadfence.ErrDenied
	}
	address := scope.Address
	return managedHTTPSSelectionRequest{
		address: store.Address(address),
		pair:    workloadfence.Pair{Generation: version.Generation, Revision: version.Revision, TargetsDigest: version.TargetsDigest},
		query: launchadmission.DirectDeploymentApprovalQuery{
			Namespace: address.AccountID, ServiceAccount: address.ApplicationID, EnvironmentID: address.EnvironmentID,
			AssignmentGeneration: strconv.FormatInt(version.Generation, 10), Revision: strconv.FormatInt(version.Revision, 10),
			ProfileID: lookup.plans.profile, ProfileDigest: lookup.plans.preparation.material.ProfileDigest,
		},
	}, nil
}

// resolve obtains its own fresh target bracket for planning and admission.
func (a *managedHTTPSAuthority) resolve(ctx context.Context, scope ownercontrol.Scope,
	component string, version kubeobserve.ManagedHTTPSRevision,
) (managedHTTPSSelection, error) {
	request, err := a.selectionRequest(ctx, scope, component, version)
	if err != nil {
		return managedHTTPSSelection{}, err
	}
	opening, err := a.lookup.readDeploymentTarget(ctx, request.query)
	if err != nil {
		return managedHTTPSSelection{}, err
	}
	spec := proto.CloneOf(opening.GetCurrent())
	bound, err := a.observeOpen(ctx, request, opening)
	if err != nil {
		return managedHTTPSSelection{}, err
	}
	closing, err := a.lookup.readDeploymentTarget(ctx, request.query)
	if err != nil {
		return managedHTTPSSelection{}, workloadfence.ErrStale
	}
	if err := a.confirmSelection(ctx, request, bound, spec, closing); err != nil {
		return managedHTTPSSelection{}, err
	}
	return bound, nil
}

// checkCurrent uses the controller's fresh bracket for this one issuer or
// route check. The plan's WAL and Kubernetes reads still run inside it, and
// the controller still reads its owner independently before the closing target.
func (a *managedHTTPSAuthority) checkCurrent(ctx context.Context, scope ownercontrol.Scope,
	component string, version kubeobserve.ManagedHTTPSRevision, check assignmentcontroller.ManagedHTTPSCurrentCheck,
	verify func(context.Context, managedHTTPSSelection) error,
) error {
	request, err := a.selectionRequest(ctx, scope, component, version)
	if err != nil {
		return err
	}
	confirmed := false
	err = check(ctx, func(ctx context.Context, opening *ioriv1.ControllerTarget) (assignmentcontroller.ManagedHTTPSPlanClosing, error) {
		bound, err := a.observeOpen(ctx, request, opening)
		if err != nil {
			return nil, err
		}
		if err := verify(ctx, bound); err != nil {
			return nil, err
		}
		return func(ctx context.Context, closing *ioriv1.ControllerTarget) error {
			err := a.confirmSelection(ctx, request, bound, opening.GetCurrent(), closing)
			confirmed = err == nil
			return err
		}, nil
	})
	if err != nil {
		return err
	}
	if !confirmed {
		return workloadfence.ErrUnavailable
	}
	return ctx.Err()
}

func (a *managedHTTPSAuthority) observeOpen(ctx context.Context, request managedHTTPSSelectionRequest,
	target *ioriv1.ControllerTarget,
) (managedHTTPSSelection, error) {
	lookup := a.lookup
	selected, err := lookup.selectDeploymentTarget(ctx, request.query, target)
	if err != nil {
		return managedHTTPSSelection{}, err
	}
	if selected.plan.Scope.Address != request.address || selected.plan.Scope.ProtectedTargetsDigest != request.pair.TargetsDigest ||
		selected.plan.ComponentID != lookup.component {
		return managedHTTPSSelection{}, workloadfence.ErrStale
	}
	policy, err := managedHTTPSBasePolicy(target, request.pair)
	if err != nil {
		return managedHTTPSSelection{}, err
	}
	policy = proto.CloneOf(policy)
	plan, err := a.planFromDeclaration(selected, target)
	if err != nil {
		return managedHTTPSSelection{}, err
	}
	native := selected.native
	key := lookup.key
	key.Address = request.address
	journal := managedHTTPSPolicyFenceRead{source: lookup.journal, object: native.Object, admission: workloadfence.BaseAdmission{
		Key: key, Pair: request.pair, ControllerIdentity: lookup.controller, PolicyGeneration: policy.GetGeneration(),
	}}
	fence, err := workloadfence.NewInstallationOpenFenceReader(key.InstallationID, key.TargetID, lookup.controller,
		lookup.cluster, lookup.home, journal, lookup.kubernetes.Read)
	if err != nil {
		return managedHTTPSSelection{}, err
	}
	open, err := fence.Observe(ctx, key.Address, request.pair)
	if err != nil || open.State != workloadfence.Open || open.WorkloadIdentity != (workloadfence.WorkloadIdentity{
		ClusterID: native.Object.ClusterID, NamespaceUID: native.Object.NamespaceUID, DeploymentUID: native.Object.UID,
		ServiceAccountUID: native.ServiceAccountUID,
	}) {
		return managedHTTPSSelection{}, workloadfence.ErrUnavailable
	}
	issuer := target.GetManagedHttpsIssuer()
	if issuer != nil && !matchesManagedIssuer(issuer, selected, request.pair) {
		return managedHTTPSSelection{}, workloadfence.ErrStale
	}
	return managedHTTPSSelection{selection: selected, plan: plan, policy: policy, issuer: proto.CloneOf(issuer)}, nil
}

func matchesManagedIssuer(issuer *ioriv1.ManagedHTTPSIssuerStatus, selected directDeploymentSelection, pair workloadfence.Pair) bool {
	native := selected.native
	object := native.Object
	uid := issuer.GetIssuerUid()
	return issuer != nil && len(issuer.ProtoReflect().GetUnknown()) == 0 && jwsv1.ValidJTI(uid) &&
		uid != object.UID && uid != object.NamespaceUID && uid != native.ServiceAccountUID &&
		issuer.GetComponentId() == selected.plan.ComponentID && issuer.GetClusterId() == object.ClusterID &&
		issuer.GetNamespaceUid() == object.NamespaceUID && issuer.GetDeploymentUid() == object.UID &&
		issuer.GetServiceAccountUid() == native.ServiceAccountUID && issuer.GetSpecDigest() == selected.specDigest &&
		issuer.GetGeneration() == pair.Generation && issuer.GetRevision() == pair.Revision &&
		issuer.GetProtectedTargetsDigest() == pair.TargetsDigest
}

func (a *managedHTTPSAuthority) confirmSelection(ctx context.Context, request managedHTTPSSelectionRequest,
	bound managedHTTPSSelection, spec *ioriv1.SpecSnapshot, target *ioriv1.ControllerTarget,
) error {
	current, err := a.lookup.selectDeploymentTarget(ctx, request.query, target)
	if err != nil || current != bound.selection || ctx.Err() != nil || !proto.Equal(target.GetCurrent(), spec) {
		return workloadfence.ErrStale
	}
	confirmedPolicy, err := managedHTTPSBasePolicy(target, request.pair)
	if err != nil || !proto.Equal(confirmedPolicy, bound.policy) || !proto.Equal(target.GetManagedHttpsIssuer(), bound.issuer) {
		return workloadfence.ErrStale
	}
	return ctx.Err()
}

// The ordinary installation admits base workloads outside policy transitions.
// Match both the active policy and the admission stored on the open fence.
func managedHTTPSBasePolicy(target *ioriv1.ControllerTarget, pair workloadfence.Pair) (*ioriv1.TrustedBuildState, error) {
	policy := target.GetTrustedBuildState()
	if policy == nil || len(policy.ProtoReflect().GetUnknown()) != 0 || policy.GetMode() != "base" ||
		policy.GetAssignmentGeneration() != pair.Generation || policy.GetGeneration() < 0 || policy.GetTransitionOpen() ||
		policy.GetTransition() != nil || target.GetActiveTrustedBuildBarrier() != nil || policy.GetPolicyId() != "" ||
		policy.GetPolicyRevision() != "" || policy.GetPolicyDigest() != "" || len(policy.GetRequiredPlatforms()) == 0 {
		return nil, workloadfence.ErrDenied
	}
	return policy, nil
}

type managedHTTPSPolicyFenceRead struct {
	source interface {
		Read(context.Context, workloadfence.Key, string) (workloadfence.Snapshot, error)
	}
	object    workloadfence.Object
	admission workloadfence.BaseAdmission
}

func (r managedHTTPSPolicyFenceRead) Read(ctx context.Context, key workloadfence.Key, command string) (workloadfence.Snapshot, error) {
	snapshot, err := r.source.Read(ctx, key, command)
	if err != nil {
		return workloadfence.Snapshot{}, err
	}
	fence := snapshot.Fence
	if fence == nil || fence.Object != r.object || fence.BaseAdmission == nil || *fence.BaseAdmission != r.admission || fence.TrustedAdmission != nil {
		return workloadfence.Snapshot{}, workloadfence.ErrStale
	}
	return snapshot, nil
}

func (a *managedHTTPSAuthority) planFromDeclaration(selected directDeploymentSelection, target *ioriv1.ControllerTarget) (*kubeobserve.ManagedHTTPSRoute, error) {
	snapshot := target.GetCurrent()
	normalized, err := spec.NormalizeV1(snapshot.GetSpec(), snapshot.GetNormalizationVersion())
	if err != nil || normalized.Digest != selected.specDigest || !proto.Equal(normalized.Spec, snapshot.GetSpec()) ||
		len(normalized.Spec.GetComponents()) != 1 || len(snapshot.GetComponentFingerprints()) != 1 {
		return nil, workloadfence.ErrStale
	}
	component := normalized.Spec.GetComponents()[0]
	fingerprint := snapshot.GetComponentFingerprints()[0]
	id := selected.plan.ComponentID
	if fingerprint.GetComponentId() != id || fingerprint.GetFingerprint() != normalized.ComponentFingerprints[id] ||
		component.GetComponentId() != id || component.GetKind() != "web" || component.GetRoute() != nil || component.GetSuspended() {
		return nil, workloadfence.ErrDenied
	}
	address := selected.plan.Scope.Address
	native := selected.native
	return kubeobserve.PlanManagedHTTPSRoute(a.profile, kubeobserve.ManagedHTTPSTarget{
		Address: kubeobserve.RouteReferenceAddress(address), ComponentID: id, Deployment: native.Object,
		ServiceAccountUID: kubeobserve.UID(native.ServiceAccountUID), Port: uint16(component.GetContainerPort()),
		ProbePath: component.GetReadinessProbe().GetPath(),
		Selector:  map[string]string{assignmentWorkloadEnvironmentLabel: address.EnvironmentID},
	})
}
