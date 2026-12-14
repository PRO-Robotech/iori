// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const routePoolEvidenceID = "pool"

// RoutePoolAuthority resolves a selection to backend identities confirmed by
// the current workload evidence owner bound to this route installation.
type RoutePoolAuthority struct {
	route    *RouteAuthority
	evidence statusevidence.Authority
	workload store.FenceTarget
}

var _ routeledger.PoolAuthority = (*RoutePoolAuthority)(nil)

func NewRoutePoolAuthority(route *RouteAuthority, evidence statusevidence.Authority, workloadTargetID string) (*RoutePoolAuthority, error) {
	if route == nil || route.targets == nil || evidence == nil || !subjectPattern.MatchString(workloadTargetID) {
		return nil, routeledger.ErrInvalid
	}
	return &RoutePoolAuthority{
		route: route, evidence: evidence, workload: store.FenceTarget{Kind: "workloads", TargetID: workloadTargetID},
	}, nil
}

func (a *RoutePoolAuthority) AuthorizeRoutePool(ctx context.Context, query routeledger.PoolQuery) (*routeledger.PoolEvidence, error) {
	if a == nil || a.evidence == nil {
		return nil, routeledger.ErrUnavailable
	}
	observedAt := query.Selection.ObservedAt
	ids := query.Selection.InstanceIDs
	if query.Fence.Revision < 1 || observedAt.IsZero() || len(ids) < 1 || len(ids) > routeledger.MaxPoolInstances {
		return nil, routeledger.ErrInvalid
	}
	requested := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !subjectPattern.MatchString(id) || requested[id] {
			return nil, routeledger.ErrInvalid
		}
		requested[id] = true
	}
	expiresAt := observedAt.Add(routeledger.PoolObservationLifetime)
	if now := time.Now(); observedAt.After(now) || !now.Before(expiresAt) {
		return nil, routeledger.ErrStale
	}
	ctx, cancel := context.WithDeadline(ctx, expiresAt)
	defer cancel()

	done := routeledger.MeasureVerifiedPoolEvidenceStage(ctx, routeledger.VerifiedPoolTargetBeforeEvidence)
	target, err := a.route.freshRouteTarget(ctx, query.Scope, query.Fence, false)
	done()
	if err != nil {
		return nil, err
	}
	if !slices.Contains(target.inventory, a.workload) {
		return nil, routeledger.ErrUnavailable
	}
	component, err := target.routeComponent(query.Scope)
	if err != nil {
		return nil, err
	}
	replicas := int(component.GetReplicas())
	partial := len(ids) < replicas
	if len(ids) > replicas || (partial && !query.AllowPartial) {
		return nil, routeledger.ErrInvalid
	}
	image, err := spec.ParseImage(component.GetImage())
	if err != nil {
		return nil, routeledger.ErrUnavailable
	}
	fingerprint := target.normalized.ComponentFingerprints[component.GetComponentId()]
	current := proto.CloneOf(target.current)
	ids = slices.Clone(ids)
	slices.Sort(ids)
	scope := statusevidence.Scope{
		Address: query.Scope.Address, AssignmentGeneration: query.Fence.Generation,
		SpecRevision: query.Fence.Revision, ProtectedTargetsDigest: query.Fence.TargetsDigest,
	}
	done = routeledger.MeasureVerifiedPoolEvidenceStage(ctx, routeledger.VerifiedPoolInstanceProfile)
	result, err := a.evidence.ReadStatusEvidence(ctx, statusevidence.ReadRequest{
		Scope: scope, ProtectedTargets: slices.Clone(target.inventory),
		Items: []statusevidence.ReadItem{{ID: routePoolEvidenceID, Kind: statusevidence.KindInstances,
			ComponentID: component.GetComponentId(), ObservedAt: observedAt, InstanceIDs: ids}},
	})
	done()
	if err != nil || ctx.Err() != nil || result.Scope != scope || len(result.Items) != 1 {
		return nil, routeledger.ErrUnavailable
	}
	row := result.Items[0]
	if row.ID != routePoolEvidenceID || row.Kind != statusevidence.KindInstances || row.Target != a.workload {
		return nil, routeledger.ErrUnavailable
	}
	if row.Result == statusevidence.MissingOrMismatch {
		return nil, routeledger.ErrStale
	}
	if row.Result != statusevidence.Confirmed || !validPoolMeasurement(row, observedAt, time.Now()) ||
		row.Route != nil || row.Job != nil || row.WorkloadRetirement != nil || len(row.Instances) != len(requested) {
		return nil, routeledger.ErrUnavailable
	}
	instances, workloadUID, err := verifiedPoolInstances(scope, row.Instances, requested, image.Digest, fingerprint, component.GetBindings())
	if err != nil {
		return nil, err
	}
	if (row.SlotEpoch != 0 && workloadUID == "") || (partial && row.SlotEpoch == 0) {
		return nil, routeledger.ErrUnavailable
	}

	// A target change during evidence read-back invalidates the decision.
	done = routeledger.MeasureVerifiedPoolEvidenceStage(ctx, routeledger.VerifiedPoolTargetAfterEvidence)
	confirmed, err := a.route.freshRouteTarget(ctx, query.Scope, query.Fence, false)
	done()
	if err != nil {
		return nil, err
	}
	if !proto.Equal(current, confirmed.current) {
		return nil, routeledger.ErrUnavailable
	}
	if !time.Now().Before(expiresAt) {
		return nil, routeledger.ErrStale
	}
	return &routeledger.PoolEvidence{
		TargetID: a.workload.TargetID, ComponentID: component.GetComponentId(), SnapshotID: row.SnapshotID,
		ObservedAt: observedAt, ValidFrom: row.ValidFrom.UTC(), WorkloadUID: workloadUID, SlotEpoch: row.SlotEpoch,
		Instances: instances, DeclaredReplicas: replicas,
	}, nil
}

func (t routeTarget) routeComponent(scope routeledger.Scope) (*ioriv1.ComponentSpec, error) {
	components := t.normalized.Spec.GetComponents()
	fingerprints := t.current.GetComponentFingerprints()
	if len(components) != len(fingerprints) {
		return nil, routeledger.ErrUnavailable
	}
	var selected *ioriv1.ComponentSpec
	for i, component := range components {
		id := component.GetComponentId()
		if fingerprints[i].GetComponentId() != id || fingerprints[i].GetFingerprint() != t.normalized.ComponentFingerprints[id] {
			return nil, routeledger.ErrUnavailable
		}
		ref := component.GetRoute()
		if component.GetKind() == "web" && ref.GetId() == scope.RouteID && ref.GetVersion() == scope.RouteVersion {
			selected = component
		}
	}
	if selected == nil {
		return nil, routeledger.ErrStale
	}
	return selected, nil
}

func validPoolMeasurement(row statusevidence.ReadEvidence, observedAt, now time.Time) bool {
	return subjectPattern.MatchString(row.SnapshotID) && row.SlotEpoch >= 0 && !row.ValidFrom.IsZero() &&
		!row.ValidThrough.IsZero() && !row.MeasuredAt.IsZero() && !row.ReadAt.IsZero() &&
		!observedAt.Before(row.ValidFrom) && !observedAt.After(row.ValidThrough) &&
		!row.ValidThrough.After(row.MeasuredAt) && !row.MeasuredAt.After(row.ReadAt) &&
		!row.ReadAt.After(now.Add(statusevidence.MaxFutureSkew))
}

func verifiedPoolInstances(scope statusevidence.Scope, instances []statusevidence.Instance, requested map[string]bool,
	imageDigest, fingerprint string, bindings []*ioriv1.EnvBinding) ([]routeledger.RouteInstance, string, error) {
	verified := make([]routeledger.RouteInstance, 0, len(instances))
	var workloadUID string
	for _, instance := range instances {
		backend := instance.Backend
		if !requested[instance.InstanceID] || backend.PodUID != instance.InstanceID ||
			!subjectPattern.MatchString(backend.ClusterID) || !subjectPattern.MatchString(backend.NamespaceUID) ||
			(instance.WorkloadUID != "" && !subjectPattern.MatchString(instance.WorkloadUID)) ||
			(len(verified) > 0 && (verified[0].Backend.ClusterID != backend.ClusterID ||
				verified[0].Backend.NamespaceUID != backend.NamespaceUID)) {
			return nil, "", routeledger.ErrUnavailable
		}
		if !instance.Ready || instance.Generation != scope.AssignmentGeneration || instance.Revision != scope.SpecRevision ||
			instance.ImageDigest != imageDigest || instance.AppliedFingerprint != fingerprint ||
			!statusevidence.ValidRuntimeImage(imageDigest, instance.RuntimeImageDigest, instance.RuntimeImageVerified) ||
			!statusevidence.MatchesBindings(bindings, instance.Bindings) ||
			(len(bindings) > 0 && (!subjectPattern.MatchString(instance.ProfileID) || !digestPattern.MatchString(instance.LaunchPlanDigest))) {
			return nil, "", routeledger.ErrStale
		}
		delete(requested, instance.InstanceID)
		if len(verified) == 0 {
			workloadUID = instance.WorkloadUID
		} else if workloadUID != instance.WorkloadUID {
			workloadUID = ""
		}
		verified = append(verified, routeledger.RouteInstance{
			Backend: backend, Generation: instance.Generation, Revision: instance.Revision, ImageDigest: imageDigest,
			RuntimeImageDigest: instance.RuntimeImageDigest, AppliedFingerprint: fingerprint,
		})
	}
	return verified, workloadUID, nil
}
