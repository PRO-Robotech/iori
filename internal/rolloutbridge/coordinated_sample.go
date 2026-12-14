// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

type StatusSampler interface {
	BeginSample(context.Context, routeledger.Scope, string, rolloutsampler.Request) (rolloutsampler.Window, error)
	FinishSample(context.Context, routeledger.Scope, string, rolloutsampler.Request, rolloutsampler.Window, time.Time) (rolloutsampler.Observation, error)
}

// ActiveRouteCapturer verifies the installed collector, exact query, controller
// identity and capture request ID before returning its evidence.
type ActiveRouteCapturer interface {
	CaptureActive(ctx context.Context, query routeledger.ActiveQuery, controllerID, requestID string) (statusevidence.ReadEvidence, error)
}

type CoordinatedSampleRequest struct {
	Scope            routeledger.Scope
	ComponentID      string
	WorkloadTargetID string
	Sampling         rolloutsampler.Request
}

type CoordinatedObservation struct {
	ObservedAt time.Time
	Workload   rolloutsampler.Observation
	Route      statusevidence.ReadEvidence
}

type statusBracket struct {
	notBefore, expiresAt time.Time
	finish               func(context.Context, time.Time) (rolloutsampler.Observation, error)
}

// ObserveRolloutStatus collects workload and HTTPS evidence at one point.
// Each bracket starts a new, bounded route capture. Every accepting instance
// must belong to the independently verified Ready set. The complete route
// snapshot retains destinations with earlier requests still draining.
func ObserveRolloutStatus(ctx context.Context, sampler StatusSampler, capture ActiveRouteCapturer,
	request CoordinatedSampleRequest) (CoordinatedObservation, error) {
	if nilOwner(sampler) {
		return CoordinatedObservation{}, routeledger.ErrInvalid
	}
	return observeRolloutStatus(ctx, capture, request, func(ctx context.Context, request CoordinatedSampleRequest) (statusBracket, error) {
		window, err := sampler.BeginSample(ctx, request.Scope, request.WorkloadTargetID, request.Sampling)
		if err != nil {
			return statusBracket{}, err
		}
		if !validWindow(window, time.Now()) {
			return statusBracket{}, routeledger.ErrUnavailable
		}
		return statusBracket{notBefore: window.NotBefore, expiresAt: window.ExpiresAt,
			finish: func(ctx context.Context, at time.Time) (rolloutsampler.Observation, error) {
				return sampler.FinishSample(ctx, request.Scope, request.WorkloadTargetID, request.Sampling, window, at)
			}}, nil
	})
}

func observeRolloutStatus(ctx context.Context, capture ActiveRouteCapturer, request CoordinatedSampleRequest,
	begin func(context.Context, CoordinatedSampleRequest) (statusBracket, error)) (CoordinatedObservation, error) {
	fence := request.Sampling.Fence
	query := routeledger.ActiveQuery{Scope: request.Scope, Generation: fence.Generation, Revision: fence.Revision,
		TargetsDigest: fence.TargetsDigest, ComponentID: request.ComponentID}
	targets, digest, ok := store.CanonicalFenceTargets(request.Sampling.ProtectedTargets)
	if nilOwner(capture) || !query.Valid() || !jwsv1.ValidID(fence.ControllerID) ||
		!jwsv1.ValidID(request.WorkloadTargetID) || !ok || digest != fence.TargetsDigest ||
		request.Sampling.Replicas <= 0 || request.Sampling.Replicas > routeledger.MaxPoolInstances ||
		!slices.Contains(targets, store.FenceTarget{Kind: "routes", TargetID: request.Scope.TargetID}) ||
		!slices.Contains(targets, store.FenceTarget{Kind: "workloads", TargetID: request.WorkloadTargetID}) {
		return CoordinatedObservation{}, routeledger.ErrInvalid
	}
	request.Sampling.ProtectedTargets = targets
	window, err := begin(ctx, request)
	if err != nil {
		return CoordinatedObservation{}, err
	}
	ctx, cancel := context.WithDeadline(ctx, window.expiresAt)
	defer cancel()
	if !waitForObservationPoint(ctx, window.notBefore) {
		return CoordinatedObservation{}, routeledger.ErrUnavailable
	}
	captureID, err := uuid.NewRandom()
	if err != nil {
		return CoordinatedObservation{}, routeledger.ErrUnavailable
	}
	route, err := capture.CaptureActive(ctx, query, fence.ControllerID, captureID.String())
	if err != nil {
		return CoordinatedObservation{}, err
	}
	at, accepting, ok := coordinatedPoint(query, window, route)
	if !ok || len(accepting) > int(request.Sampling.Replicas) || !waitForObservationPoint(ctx, at) {
		return CoordinatedObservation{}, routeledger.ErrUnavailable
	}
	workload, err := window.finish(ctx, at)
	if err != nil {
		return CoordinatedObservation{}, err
	}
	ids := slices.Clone(workload.Selection.InstanceIDs)
	slices.Sort(ids)
	if ctx.Err() != nil || !workload.Selection.ObservedAt.Equal(at) || !jwsv1.ValidID(workload.SnapshotID) ||
		len(ids) < len(accepting) || len(ids) > int(request.Sampling.Replicas) {
		return CoordinatedObservation{}, routeledger.ErrUnavailable
	}
	for i, id := range ids {
		if !jwsv1.ValidID(id) || (i > 0 && id == ids[i-1]) {
			return CoordinatedObservation{}, routeledger.ErrUnavailable
		}
	}
	for _, id := range accepting {
		if _, found := slices.BinarySearch(ids, id); !found {
			return CoordinatedObservation{}, routeledger.ErrUnavailable
		}
	}
	return CoordinatedObservation{ObservedAt: at, Workload: workload, Route: route}, nil
}

func coordinatedPoint(query routeledger.ActiveQuery, window statusBracket,
	evidence statusevidence.ReadEvidence) (time.Time, []string, bool) {
	route := evidence.Route
	target := store.FenceTarget{Kind: "routes", TargetID: query.Scope.TargetID}
	if evidence.Kind != statusevidence.KindRoute || evidence.Result != statusevidence.Confirmed || evidence.Target != target ||
		!jwsv1.ValidID(evidence.SnapshotID) || route == nil || route.RouteID != query.Scope.RouteID || route.RouteVersion != query.Scope.RouteVersion ||
		route.ComponentID != query.ComponentID || route.RemovedAtRevision != 0 || route.InstalledFence == nil ||
		route.InstalledFence.Generation != query.Generation || route.InstalledFence.Revision != query.Revision ||
		evidence.ValidFrom.Unix() <= 0 || !evidence.ValidThrough.Equal(evidence.MeasuredAt) || evidence.ReadAt.Before(evidence.MeasuredAt) {
		return time.Time{}, nil, false
	}
	probe := route.Probe
	if probe == nil || !jwsv1.ValidID(probe.ID) || !jwsv1.ValidID(route.EdgeConfigVersion) ||
		!probe.TLSVerified || probe.HTTPStatus < http.StatusOK || probe.HTTPStatus >= http.StatusMultipleChoices ||
		probe.SnapshotID != evidence.SnapshotID || probe.EdgeConfigVersion != route.EdgeConfigVersion ||
		probe.StartedAt.Before(evidence.ValidFrom) || probe.CompletedAt.Before(probe.StartedAt) {
		return time.Time{}, nil, false
	}
	at := maxTime(window.notBefore, evidence.ValidFrom, probe.CompletedAt).UTC()
	if !at.Equal(at.Truncate(time.Millisecond)) {
		at = at.Truncate(time.Millisecond).Add(time.Millisecond)
	}
	if at.After(evidence.MeasuredAt) || !at.Before(window.expiresAt) {
		return time.Time{}, nil, false
	}
	var accepting []string
	seen := make(map[string]bool, len(route.Destinations))
	var probeAccepted bool
	for _, destination := range route.Destinations {
		backend, instance := destination.Backend, destination.Instance
		id := backend.PodUID
		if !jwsv1.ValidID(backend.ClusterID) || !jwsv1.ValidID(backend.NamespaceUID) || !jwsv1.ValidID(id) ||
			seen[id] || instance == nil || instance.InstanceID != id || instance.Backend != backend {
			return time.Time{}, nil, false
		}
		seen[id] = true
		if destination.Accepting {
			if instance.Generation != query.Generation || instance.Revision != query.Revision {
				return time.Time{}, nil, false
			}
			accepting = append(accepting, id)
			probeAccepted = probeAccepted || destination.Backend == probe.Backend
		}
	}
	slices.Sort(accepting)
	return at, accepting, probeAccepted
}

func maxTime(first time.Time, others ...time.Time) time.Time {
	for _, at := range others {
		if at.After(first) {
			first = at
		}
	}
	return first
}

func waitForObservationPoint(ctx context.Context, at time.Time) bool {
	if delay := time.Until(at); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
		}
	}
	return ctx.Err() == nil
}
