// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"encoding/json"
	"math"
	"slices"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

func placementAssignmentScope(raw assignmentPlanReplyScope) (assignmentPlanScope, bool) {
	if !wireIDPattern.MatchString(raw.InstallationID) || !validFixedPlacementAddress(raw.Address) ||
		!referencePattern.MatchString(raw.ControllerSubjectID) || raw.Generation < 1 || raw.SpecRevision == nil {
		return assignmentPlanScope{}, false
	}
	scope := assignmentPlanScope{InstallationID: raw.InstallationID, Address: raw.Address, ControllerSubjectID: raw.ControllerSubjectID,
		Generation: raw.Generation, SpecRevision: *raw.SpecRevision}
	if raw.PinnedTargetsDigest != nil {
		if !wireDigestPattern.MatchString(*raw.PinnedTargetsDigest) {
			return assignmentPlanScope{}, false
		}
		scope.PinnedTargetsDigest = *raw.PinnedTargetsDigest
	}
	return scope, true
}

func decodePlacementAssignmentState(raw json.RawMessage, digest string, scope assignmentPlanScope) (assignmentPlanState, bool) {
	var state assignmentPlanState
	if decodeObject(raw, &state) != nil {
		return assignmentPlanState{}, false
	}
	actual, err := jcsDigest(raw)
	if err != nil || actual != digest || !validPlacementAssignmentState(state, scope) {
		return assignmentPlanState{}, false
	}
	// The typed encoding also checks presence for zero values and omitted
	// fields, such as an explicit false overflow marker or a missing array.
	encoded, err := json.Marshal(state)
	if err != nil {
		return assignmentPlanState{}, false
	}
	typed, err := jcsDigest(encoded)
	return state, err == nil && typed == actual
}

func validPlacementAssignmentState(state assignmentPlanState, scope assignmentPlanScope) bool {
	if !validPlacementDesired(state.Desired, scope.SpecRevision) || !validPlacementGeneration(state.Latest) ||
		!validPlacementGeneration(state.Active) || !validPlacementHandoff(state, scope) ||
		len(state.RouteRetirements) > store.MaxRouteRetirements || len(state.WorkloadRetirements) > store.MaxWorkloadRetirements {
		return false
	}
	routes := make(map[selectorRef]struct{}, len(state.RouteRetirements))
	for _, item := range state.RouteRetirements {
		ref := selectorRef{ID: item.RouteID, Version: item.RouteVersion}
		if _, duplicate := routes[ref]; duplicate || !validPlacementRouteRef(ref) ||
			item.RemovedAtRevision < 1 || item.RemovedAtRevision > scope.SpecRevision {
			return false
		}
		routes[ref] = struct{}{}
	}
	workloads := make([]store.WorkloadRetirement, len(state.WorkloadRetirements))
	for i, item := range state.WorkloadRetirements {
		workloads[i] = store.WorkloadRetirement{ComponentID: item.ComponentID, ComponentKind: item.ComponentKind,
			RemovedAtRevision: int64(item.RemovedAtRevision)}
	}
	return store.ValidWorkloadRetirements(workloads, state.MoreWorkloadRetirements, int64(scope.SpecRevision))
}

func validPlacementDesired(desired *assignmentDesired, revision decimal) bool {
	if revision == 0 {
		return desired == nil
	}
	if desired == nil || !wireDigestPattern.MatchString(desired.Digest) || len(desired.Components) == 0 || len(desired.Components) > 32 {
		return false
	}
	components := make(map[string]struct{}, len(desired.Components))
	routes := make(map[string]struct{})
	for _, component := range desired.Components {
		if _, duplicate := components[component.ComponentID]; duplicate || !componentIDPattern.MatchString(component.ComponentID) {
			return false
		}
		components[component.ComponentID] = struct{}{}
		switch component.Kind {
		case "job":
			if !referencePattern.MatchString(component.RunKey) {
				return false
			}
		case "web", "worker":
			if component.RunKey != "" {
				return false
			}
		default:
			return false
		}
		if component.Route != nil {
			id := component.Route.ID
			if _, duplicate := routes[id]; duplicate || component.Kind != "web" || !validPlacementRouteRef(*component.Route) {
				return false
			}
			routes[id] = struct{}{}
		}
	}
	return true
}

func validPlacementRouteRef(ref selectorRef) bool {
	return referencePattern.MatchString(ref.ID) && referencePattern.MatchString(ref.Version)
}

func validPlacementGeneration(generation *assignmentGeneration) bool {
	if generation == nil {
		return true
	}
	targets, digest, ok := store.CanonicalFenceTargets(generation.Targets)
	return ok && generation.Generation > 0 && referencePattern.MatchString(generation.ControllerSubjectID) &&
		digest == generation.TargetsDigest && slices.Equal(targets, generation.Targets)
}

func validPlacementHandoff(state assignmentPlanState, scope assignmentPlanScope) bool {
	latest, active := state.Latest, state.Active
	if active != nil && (latest == nil || active.Generation > latest.Generation ||
		(active.Generation == latest.Generation && (active.ControllerSubjectID != latest.ControllerSubjectID ||
			active.TargetsDigest != latest.TargetsDigest || !slices.Equal(active.Targets, latest.Targets)))) {
		return false
	}
	if scope.PinnedTargetsDigest != "" {
		return latest != nil && scope.Generation == latest.Generation && scope.ControllerSubjectID == latest.ControllerSubjectID &&
			scope.PinnedTargetsDigest == latest.TargetsDigest
	}
	var previous decimal
	if latest != nil {
		previous = latest.Generation
	}
	return previous < math.MaxInt64 && scope.Generation == previous+1
}

func validPlacementReadScope(scope wireScope) bool {
	return wireIDPattern.MatchString(scope.InstallationID) && validFixedPlacementAddress(scope.Address) &&
		scope.AssignmentGeneration > 0 && scope.SpecRevision > 0 && wireDigestPattern.MatchString(scope.ProtectedTargetsDigest)
}

type placementOwnerReadItem struct {
	ItemID         string          `json:"itemId"`
	Kind           string          `json:"kind"`
	Selector       json.RawMessage `json:"selector"`
	SelectorDigest string          `json:"selectorDigest"`
}

type placementReadInput struct {
	item   statusevidence.ReadItem
	digest string
}

func decodePlacementReadItems(ctx context.Context, packet placementRequest) ([]placementReadInput, bool) {
	items := make([]placementReadInput, 0, len(packet.Items))
	ids := make(map[string]struct{}, len(packet.Items))
	for _, raw := range packet.Items {
		if ctx.Err() != nil {
			return nil, false
		}
		var input placementOwnerReadItem
		if decodeObject(raw, &input) != nil || !wireDigestPattern.MatchString(input.SelectorDigest) {
			return nil, false
		}
		if _, duplicate := ids[input.ItemID]; duplicate {
			return nil, false
		}
		item, ok := decodePlacementReadSelector(input, int64(packet.Scope.SpecRevision))
		if !ok {
			return nil, false
		}
		ids[item.ID] = struct{}{}
		items = append(items, placementReadInput{item: item, digest: input.SelectorDigest})
	}
	return items, true
}

func decodePlacementReadSelector(input placementOwnerReadItem, revision int64) (statusevidence.ReadItem, bool) {
	item, err := readPlacementSelector(input)
	if err != nil {
		return statusevidence.ReadItem{}, false
	}
	// Verify the digest of the actual selector object and the digest of its
	// kind-specific projection. This binds both spelling rules and semantics.
	raw, err := json.Marshal(placementItem{ItemID: input.ItemID, Kind: input.Kind, Selector: input.Selector})
	if err != nil {
		return statusevidence.ReadItem{}, false
	}
	actual, err := jcsDigest(raw)
	if err != nil || actual != input.SelectorDigest {
		return statusevidence.ReadItem{}, false
	}
	typed, err := selectorFor(item, revision)
	if err != nil {
		return statusevidence.ReadItem{}, false
	}
	_, digest, err := marshalPlacementItem(typed)
	return item, err == nil && digest == actual
}

func readPlacementSelector(input placementOwnerReadItem) (statusevidence.ReadItem, error) {
	item := statusevidence.ReadItem{ID: input.ItemID, Kind: input.Kind}
	switch input.Kind {
	case statusevidence.KindInstances:
		var selector instanceSelector
		err := decodeObject(input.Selector, &selector)
		item.ComponentID, item.InstanceIDs, item.ObservedAt = selector.ComponentID, selector.InstanceIDs, selector.ObservedAt.Time
		return item, err
	case statusevidence.KindRoute, statusevidence.KindRetiredRoute:
		var selector routeSelector
		err := decodeObject(input.Selector, &selector)
		item.ComponentID, item.RouteID, item.RouteVersion = selector.ComponentID, selector.Ref.ID, selector.Ref.Version
		item.SnapshotID, item.RemovedAtRevision = selector.SnapshotID, int64(selector.RemovedAtRevision)
		return item, err
	case statusevidence.KindJob:
		var selector jobSelector
		err := decodeObject(input.Selector, &selector)
		item.ComponentID, item.RunKey = selector.ComponentID, selector.RunKey
		item.RunDefinitionDigest, item.ExecutionEvidenceRef = selector.RunDefinitionDigest, selector.ExecutionRef
		return item, err
	case statusevidence.KindRetiredWorkload:
		var selector retiredWorkloadSelector
		err := decodeObject(input.Selector, &selector)
		item.ComponentID, item.ComponentKind = selector.ComponentID, selector.ComponentKind
		item.SnapshotID, item.RemovedAtRevision = selector.SnapshotID, int64(selector.RemovedAtRevision)
		return item, err
	default:
		return statusevidence.ReadItem{}, errMalformedEvidence
	}
}
