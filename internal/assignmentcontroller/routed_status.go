// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/rolloutbridge"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var errRoutedStatusEvidence = errors.New("routed status requires matching HTTPS and bound workload observations")

// RoutedStatusProfile reads the owner's HTTPS capture and the bound workload
// snapshot published by the installed routed sampler.
type RoutedStatusProfile struct {
	EvidenceTargetID string
	Endpoint         string
	Capture          rolloutbridge.ActiveRouteCapturer
	Readback         rolloutsampler.RuntimeReader
}

type routedStatusSampler interface {
	ObserveStatus(context.Context, rolloutbridge.ActiveRouteCapturer, rolloutbridge.CoordinatedSampleRequest) (rolloutbridge.CoordinatedObservation, error)
}

func (p RoutedStatusProfile) collect(ctx context.Context, target *ioriv1.ControllerTarget, enrollment Enrollment) (time.Time, *ioriv1.ComponentObservation, error) {
	if enrollment.RoutedBootstrap == nil || p.Capture == nil || p.Readback == nil || p.Endpoint == "" ||
		ownerIndex(enrollment, "workloads", p.EvidenceTargetID) < 0 {
		return time.Time{}, nil, errRoutedStatusEvidence
	}
	b, intent, err := selectRoutedBootstrap(target, enrollment)
	if err != nil {
		return time.Time{}, nil, err
	}
	sampler, supported := b.Sampler.(routedStatusSampler)
	if !supported || intent.Pair.Revision == 0 {
		return time.Time{}, nil, errRoutedStatusEvidence
	}
	components := target.GetCurrent().GetSpec().GetComponents()
	componentIndex := slices.IndexFunc(components, func(c *ioriv1.ComponentSpec) bool {
		return c.GetComponentId() == b.ComponentID
	})
	if componentIndex < 0 {
		return time.Time{}, nil, errRoutedDeclaration
	}
	component := components[componentIndex]
	image, err := spec.ParseImage(component.GetImage())
	if err != nil {
		return time.Time{}, nil, err
	}

	fence := routeledger.Fence{Generation: intent.Pair.Generation, Revision: intent.Pair.Revision,
		TargetsDigest: intent.Pair.Digest, ControllerID: b.route.ControllerID}
	observed, err := sampler.ObserveStatus(ctx, p.Capture, rolloutbridge.CoordinatedSampleRequest{
		Scope: b.scope, ComponentID: b.ComponentID, WorkloadTargetID: b.BootstrapTargetID,
		Sampling: rolloutsampler.Request{Fence: fence, ProtectedTargets: targets(enrollment), Replicas: intent.Replicas},
	})
	if err != nil {
		return time.Time{}, nil, fmt.Errorf("observe routed component %s: %w", b.ComponentID, err)
	}
	at := observed.ObservedAt.UTC()
	route, workload := observed.Route.Route, observed.Workload
	if at.Unix() <= 0 || !at.Equal(at.Truncate(time.Millisecond)) ||
		route == nil || route.Endpoint != p.Endpoint || at.Before(observed.Route.ValidFrom) || at.After(observed.Route.ValidThrough) ||
		!workload.Selection.ObservedAt.Equal(at) || !jwsv1.ValidID(workload.SnapshotID) ||
		len(workload.Selection.InstanceIDs) > int(intent.Replicas) {
		return time.Time{}, nil, errRoutedStatusEvidence
	}
	selection, err := effectreadback.CanonicalWorkloadSelection(effectreadback.WorkloadSelection{
		InstallationID: b.scope.InstallationID, TargetID: p.EvidenceTargetID, ComponentID: b.ComponentID,
		Scope: statusevidence.Scope{Address: b.scope.Address, AssignmentGeneration: fence.Generation,
			SpecRevision: fence.Revision, ProtectedTargetsDigest: fence.TargetsDigest},
		InstanceIDs: workload.Selection.InstanceIDs,
	})
	if err != nil {
		return time.Time{}, nil, errRoutedStatusEvidence
	}
	snapshot, err := p.Readback.ReadWorkloadSnapshot(ctx, effectreadback.WorkloadSnapshotQuery{
		WorkloadSelection: selection, ObservedAt: at,
	})
	if err != nil {
		return time.Time{}, nil, fmt.Errorf("read bound workload snapshot: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return time.Time{}, nil, err
	}
	instances, err := routedStatusInstances(snapshot, workload.SnapshotID, selection, at, b.Slots[b.chosen], intent, component, image.Digest)
	if err != nil {
		return time.Time{}, nil, err
	}
	claim, allDestinationsReady, err := routedStatusRoute(observed.Route, instances, intent, image.Digest)
	if err != nil {
		return time.Time{}, nil, err
	}
	row := &ioriv1.ComponentObservation{ComponentId: b.ComponentID, Kind: "web", State: "pending", Route: claim}
	for _, instance := range instances {
		row.ReadyInstances = append(row.ReadyInstances, routedInstanceClaim(instance))
	}
	if allDestinationsReady && len(instances) == int(intent.Replicas) {
		row.State = "ready"
	}
	return at, row, nil
}

func routedStatusInstances(snapshot *effectreadback.WorkloadSnapshot, snapshotID string, selection effectreadback.WorkloadSelection,
	at time.Time, slot RoutedBootstrapSlot, intent routedIntent, component *ioriv1.ComponentSpec, image string) ([]statusevidence.Instance, error) {
	if snapshot == nil || snapshot.SnapshotID != snapshotID ||
		!snapshot.ValidFrom.Equal(at) || !snapshot.ValidThrough.Equal(at) {
		return nil, errRoutedStatusEvidence
	}
	bound, err := effectreadback.CanonicalWorkloadSnapshot(*snapshot)
	if err != nil || bound.InstallationID != selection.InstallationID || bound.Scope != selection.Scope ||
		bound.TargetID != selection.TargetID || bound.ComponentID != selection.ComponentID ||
		!slices.Equal(bound.InstanceIDs, selection.InstanceIDs) {
		return nil, errRoutedStatusEvidence
	}
	instances, slotEpoch, err := bound.InstanceEvidence()
	if err != nil || slotEpoch <= 0 {
		return nil, errRoutedStatusEvidence
	}
	for _, instance := range instances {
		if !instance.Ready || instance.WorkloadUID != slot.DeploymentUID || instance.ProfileID == "" ||
			instance.Backend.ClusterID != slot.ClusterID || instance.Backend.NamespaceUID != slot.NamespaceUID ||
			instance.Generation != intent.Pair.Generation || instance.Revision != intent.Pair.Revision ||
			instance.ImageDigest != image || instance.AppliedFingerprint != intent.Fingerprint ||
			!statusevidence.ValidRuntimeImage(image, instance.RuntimeImageDigest, instance.RuntimeImageVerified) ||
			!statusevidence.MatchesBindings(component.GetBindings(), instance.Bindings) {
			return nil, errRoutedStatusEvidence
		}
	}
	return instances, nil
}

func routedStatusRoute(evidence statusevidence.ReadEvidence, instances []statusevidence.Instance, intent routedIntent,
	image string) (*ioriv1.RouteEvidence, bool, error) {
	route := evidence.Route
	probe := route.Probe
	if probe == nil || probe.SnapshotID != evidence.SnapshotID {
		return nil, false, errRoutedStatusEvidence
	}
	claim := &ioriv1.RouteEvidence{
		Ref:      &ioriv1.ExternalRef{Id: route.RouteID, Version: route.RouteVersion},
		Endpoint: route.Endpoint, DestinationSnapshotId: evidence.SnapshotID, ProbeHttpStatus: proto.Int32(probe.HTTPStatus),
	}
	byUID := make(map[string]statusevidence.Instance, len(instances))
	for _, instance := range instances {
		byUID[instance.InstanceID] = instance
	}
	allReady := true
	for _, destination := range route.Destinations {
		instance := destination.Instance
		if instance == nil || instance.Generation <= 0 || instance.Generation > intent.Pair.Generation ||
			instance.Revision <= 0 || instance.Revision > intent.Pair.Revision ||
			!digestPattern.MatchString(instance.AppliedFingerprint) ||
			!statusevidence.ValidRuntimeImage(instance.ImageDigest, instance.RuntimeImageDigest, instance.RuntimeImageVerified) ||
			(instance.Revision == intent.Pair.Revision && (instance.ImageDigest != image || instance.AppliedFingerprint != intent.Fingerprint)) {
			return nil, false, errRoutedStatusEvidence
		}
		ready, matched := byUID[instance.InstanceID]
		if matched && (ready.Backend != instance.Backend || ready.Generation != instance.Generation ||
			ready.Revision != instance.Revision || ready.ImageDigest != instance.ImageDigest ||
			ready.RuntimeImageDigest != instance.RuntimeImageDigest || ready.AppliedFingerprint != instance.AppliedFingerprint) {
			return nil, false, errRoutedStatusEvidence
		}
		allReady = allReady && matched
		claim.ActiveDestinations = append(claim.ActiveDestinations, routedInstanceClaim(*instance))
		if destination.Accepting && destination.Backend == probe.Backend {
			claim.ProbeVerifiedRevision = proto.Int64(instance.Revision)
		}
	}
	if claim.ProbeVerifiedRevision == nil {
		return nil, false, errRoutedStatusEvidence
	}
	return claim, allReady, nil
}

func routedInstanceClaim(instance statusevidence.Instance) *ioriv1.InstanceEvidence {
	return &ioriv1.InstanceEvidence{
		InstanceId: instance.InstanceID, Revision: instance.Revision, ImageDigest: instance.ImageDigest,
		RuntimeImageDigest: instance.RuntimeImageDigest, AppliedFingerprint: instance.AppliedFingerprint,
	}
}
