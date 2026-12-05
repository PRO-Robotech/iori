// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package statusevidence

import (
	"context"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func (e *evaluator) evaluateRoute(ctx context.Context, item work, status *ioriv1.ComponentStatus, ready map[string]Instance, result *Result) (bool, error) {
	id := item.input.GetComponentId()
	status.Route = &ioriv1.RouteStatus{State: "unverified"}
	if item.route == "" {
		result.addDiagnostic(id, "ROUTE_UNVERIFIED", "verify_route", "route_provider", "wait_for_reconciliation")
		return false, nil
	}
	field := item.field + "/route"
	row := e.rows[item.route]
	claim := item.input.GetRoute()
	ref := refOf(claim.GetRef())
	route, err := checkRouteRow(row, ref, field)
	if err != nil {
		return false, err
	}
	if route.ComponentID != id || route.RemovedAtRevision != 0 || route.Endpoint != claim.GetEndpoint() || !validEndpoint(route.Endpoint) {
		return false, invalid(field, "route, component, or HTTPS endpoint does not match the effect owner's evidence")
	}
	destinations := route.Destinations
	if err := checkDestinations(destinations); err != nil {
		return false, err
	}
	if len(destinations) != len(claim.GetActiveDestinations()) {
		return false, invalid(field+"/activeDestinations", "active destinations must exactly match the full snapshot")
	}
	byID := make(map[string]Instance, len(destinations))
	for _, dest := range destinations {
		if dest.Instance == nil {
			return false, invalid(field+"/activeDestinations", "each active destination must be attributable to a verified instance")
		}
		instance := *dest.Instance
		if _, repeated := byID[instance.InstanceID]; repeated {
			return false, apierror.Dependency()
		}
		byID[instance.InstanceID] = instance
	}
	serving := make([]int64, 0, len(destinations))
	allCurrentReady := len(destinations) > 0
	var hasPreviousGeneration bool
	for _, submitted := range claim.GetActiveDestinations() {
		instance, found := byID[submitted.GetInstanceId()]
		if !found || !matchesInstance(submitted, instance) {
			return false, invalid(field+"/activeDestinations", "destination facts must match the effect owner's evidence")
		}
		if err := e.verifyRouteInstance(ctx, id, field+"/activeDestinations", instance); err != nil {
			return false, err
		}
		workload, matched := ready[instance.InstanceID]
		if matched && (workload.Backend != instance.Backend || workload.Generation != instance.Generation || !matchesInstance(submitted, workload)) {
			return false, invalid(field+"/activeDestinations", "route and workload evidence disagree about the same instance")
		}
		allCurrentReady = allCurrentReady && matched && instance.Generation == e.report.GetAssignmentGeneration() &&
			instance.Revision == e.report.GetSpecRevision()
		hasPreviousGeneration = hasPreviousGeneration || instance.Generation < e.report.GetAssignmentGeneration()
		addImage(status, instance.ImageDigest, instance.RuntimeImageDigest)
		serving = append(serving, instance.Revision)
	}
	slices.Sort(serving)
	serving = slices.Compact(serving)
	status.Route.ServingRevisions = serving
	switch {
	case len(serving) > 1:
		status.Route.State = "mixed"
		result.addDiagnostic(id, "MIXED_TRAFFIC", "verify_route", "route_provider", "wait_for_reconciliation")
	case len(serving) == 1 && serving[0] != e.report.GetSpecRevision():
		status.Route.State = "previous_revision"
	case len(serving) == 1:
		status.Route.State = "current"
	}
	result.Routes = append(result.Routes, store.StatusRouteEvidence{
		RouteID: ref.id, RouteVersion: ref.version, SnapshotID: row.SnapshotID, MeasuredAt: row.MeasuredAt,
		ActiveDestinationCount: int32(len(destinations)), HasPreviousGeneration: hasPreviousGeneration, ServingRevisions: serving,
	})

	probeReady, err := e.evaluateProbe(field, claim, row, route, destinations)
	if err != nil {
		return false, err
	}
	if route.InstalledFence != nil && !validFence(route.InstalledFence, e.report.GetAssignmentGeneration()) {
		return false, invalid(field, "owner reported an impossible route fence")
	}
	fenced := route.InstalledFence != nil && route.InstalledFence.Generation == e.report.GetAssignmentGeneration() &&
		route.InstalledFence.Revision == e.report.GetSpecRevision()
	if !fenced {
		result.addDiagnostic(id, "UNVERIFIED_FENCE", "verify_route", "route_provider", "wait_for_reconciliation")
	}
	if !probeReady {
		result.addDiagnostic(id, "PROBE_FAILED", "verify_route", "route_provider", "wait_for_reconciliation")
	}
	routeVerified := allCurrentReady && covers(row, e.observedAt)
	if !routeVerified {
		result.addDiagnostic(id, "ROUTE_UNVERIFIED", "verify_route", "route_provider", "wait_for_reconciliation")
	}
	if fenced && probeReady && routeVerified {
		status.VerifiedEndpoint = proto.String(route.Endpoint)
		return true, nil
	}
	return false, nil
}

func checkRouteRow(row ReadEvidence, ref routeRef, field string) (*Route, error) {
	route := row.Route
	if route == nil || row.Job != nil || len(row.Instances) != 0 || route.EdgeConfigVersion == "" {
		return nil, apierror.Dependency()
	}
	if route.RouteID != ref.id || route.RouteVersion != ref.version {
		return nil, invalid(field+"/ref", "route reference does not match the effect owner's evidence")
	}
	return route, nil
}

func checkDestinations(destinations []Destination) error {
	if len(destinations) > maxTargets {
		return apierror.Dependency()
	}
	ids := make(map[string]bool, len(destinations))
	backends := make(map[Backend]bool, len(destinations))
	for _, dest := range destinations {
		if !opaqueID.MatchString(dest.ID) || ids[dest.ID] || dest.InFlight < 0 || (!dest.Accepting && dest.InFlight == 0) {
			return apierror.Dependency()
		}
		ids[dest.ID] = true
		if dest.Backend != (Backend{}) {
			if !validBackend(dest.Backend) || backends[dest.Backend] {
				return apierror.Dependency()
			}
			backends[dest.Backend] = true
		}
		if dest.Instance != nil && (!validBackend(dest.Backend) || dest.Instance.Backend != dest.Backend) {
			return apierror.Dependency()
		}
	}
	return nil
}

func validFence(fence *Fence, generation int64) bool {
	return fence.Generation > 0 && fence.Generation <= generation && fence.Revision >= 0
}

func (e *evaluator) evaluateProbe(field string, claim *ioriv1.RouteEvidence, row ReadEvidence, route *Route, destinations []Destination) (bool, error) {
	if claim.ProbeHttpStatus == nil && claim.ProbeVerifiedRevision == nil {
		return false, nil
	}
	field += "/probeHttpStatus"
	probe := route.Probe
	if probe == nil || !opaqueID.MatchString(probe.ID) || probe.SnapshotID != row.SnapshotID ||
		probe.EdgeConfigVersion != route.EdgeConfigVersion || probe.StartedAt.IsZero() ||
		probe.StartedAt.After(probe.CompletedAt) || probe.CompletedAt.After(e.observedAt) ||
		probe.HTTPStatus < 100 || probe.HTTPStatus > 599 ||
		(claim.ProbeHttpStatus != nil && claim.GetProbeHttpStatus() != probe.HTTPStatus) {
		return false, invalid(field, "probe must match the same route snapshot, HTTP response, and observation time")
	}
	var revision int64
	var accepting bool
	for _, dest := range destinations {
		if dest.Instance != nil && dest.Backend == probe.Backend {
			revision = dest.Instance.Revision
			accepting = dest.Accepting
			break
		}
	}
	if claim.ProbeVerifiedRevision != nil && (!probe.TLSVerified || revision == 0 || claim.GetProbeVerifiedRevision() != revision) {
		return false, invalid(field, "probe revision must come from the actual attributed HTTPS backend")
	}
	return accepting && claim.ProbeHttpStatus != nil && claim.ProbeVerifiedRevision != nil && revision == e.report.GetSpecRevision() &&
		probe.HTTPStatus >= 200 && probe.HTTPStatus < 300 && covers(row, probe.StartedAt) && covers(row, probe.CompletedAt), nil
}

func (e *evaluator) evaluateRetirement(ctx context.Context, item retirement) (store.StatusRouteEvidence, error) {
	row := e.rows[item.item]
	claim := item.input
	ref := refOf(claim.GetRef())
	route, err := checkRouteRow(row, ref, item.field)
	if err != nil {
		return store.StatusRouteEvidence{}, err
	}
	if route.RemovedAtRevision != claim.GetRemovedAtRevision() || route.Probe != nil {
		return store.StatusRouteEvidence{}, invalid(item.field, "owner snapshot must match the exact retirement episode")
	}
	current := e.query.DesiredRevision == e.report.GetSpecRevision()
	if !current {
		if err := e.verifyHistoricalRemoval(ctx, item.field, ref, route.RemovedAtRevision); err != nil {
			return store.StatusRouteEvidence{}, err
		}
	}
	destinations := route.Destinations
	if err := checkDestinations(destinations); err != nil {
		return store.StatusRouteEvidence{}, err
	}
	serving := make([]int64, 0, len(destinations))
	var unknown int32
	for _, dest := range destinations {
		if dest.Instance == nil {
			unknown++
			continue
		}
		instance := *dest.Instance
		if err := e.verifyRouteInstance(ctx, "", item.field, instance); err != nil {
			return store.StatusRouteEvidence{}, err
		}
		serving = append(serving, instance.Revision)
	}
	slices.Sort(serving)
	serving = slices.Compact(serving)
	submitted := slices.Clone(claim.GetServingRevisions())
	slices.Sort(submitted)
	if claim.GetActiveDestinationsForEnvironment() != int32(len(destinations)) ||
		claim.GetUnattributedDestinationCount() != unknown || !slices.Equal(submitted, serving) {
		return store.StatusRouteEvidence{}, invalid(item.field, "retirement destination counts and serving revisions must match the full snapshot")
	}
	var fenceRevision, allowedFenceRevision int64
	if route.InstalledFence != nil {
		if !validFence(route.InstalledFence, e.report.GetAssignmentGeneration()) {
			return store.StatusRouteEvidence{}, invalid(item.field, "owner reported an impossible retirement fence")
		}
		fenceRevision = route.InstalledFence.Revision
		if current && route.InstalledFence.Generation == e.report.GetAssignmentGeneration() && e.fresh() {
			allowedFenceRevision = fenceRevision
		}
	}
	if claim.GetInstalledFenceRevision() != fenceRevision {
		return store.StatusRouteEvidence{}, invalid(item.field+"/installedFenceRevision", "installed fence must match the same traffic snapshot")
	}
	result := store.StatusRouteEvidence{
		RouteID: ref.id, RouteVersion: ref.version, RemovedAtRevision: route.RemovedAtRevision, SnapshotID: row.SnapshotID,
		InstalledFenceRevision: allowedFenceRevision, MeasuredAt: row.MeasuredAt,
		ActiveDestinationCount: int32(len(destinations)), UnattributedDestinationCount: unknown, ServingRevisions: serving,
	}
	return result, nil
}

func (e *evaluator) fresh() bool { return e.query.Now.Before(e.observedAt.Add(Freshness)) }

func (e *evaluator) verifyRouteInstance(ctx context.Context, componentID, field string, instance Instance) error {
	config, err := e.loadConfig(ctx, instance.Revision, field)
	if err != nil {
		return err
	}
	if componentID == "" || instance.Revision != e.report.GetSpecRevision() {
		for id, component := range config {
			if component.spec.GetKind() == "web" && instance.AppliedFingerprint == component.fingerprint {
				return e.verifyInstance(ctx, id, field, instance, false)
			}
		}
	}
	return e.verifyInstance(ctx, componentID, field, instance, false)
}

func (e *evaluator) verifyHistoricalRemoval(ctx context.Context, field string, ref routeRef, revision int64) error {
	if revision <= 1 {
		return invalid(field, "the initial declaration cannot remove a route")
	}
	previous, err := e.loadConfig(ctx, revision-1, field)
	if err != nil {
		return err
	}
	removed, err := e.loadConfig(ctx, revision, field)
	if err != nil {
		return err
	}
	if routeComponent(previous, ref) == "" || routeComponent(removed, ref) != "" {
		return invalid(field, "the saved declarations do not identify this removal episode")
	}
	return nil
}

func routeComponent(components map[string]componentConfig, ref routeRef) string {
	for id, component := range components {
		if refOf(component.spec.GetRoute()) == ref {
			return id
		}
	}
	return ""
}
