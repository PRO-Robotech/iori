// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

// FixedPlacementProfile задаёт полное множество разрешённых целей одного
// Environment, включая всю историю допуска к эффектам.
type FixedPlacementProfile struct {
	Address          FixedPlacementAddress           `json:"address"`
	Readers          []string                        `json:"readers"`
	Controllers      []string                        `json:"controllers"`
	Targets          []store.FenceTarget             `json:"targets"`
	WorkloadTargetID string                          `json:"workloadTargetId,omitempty"`
	JobTargetID      string                          `json:"jobTargetId,omitempty"`
	Routes           []FixedPlacementRoute           `json:"routes,omitempty"`
	RetiredRoutes    []FixedPlacementRetiredRoute    `json:"retiredRoutes,omitempty"`
	RetiredWorkloads []FixedPlacementRetiredWorkload `json:"retiredWorkloads,omitempty"`
}

type FixedPlacementAddress wireAddress

type FixedPlacementRoute struct {
	RouteID      string `json:"routeId"`
	RouteVersion string `json:"routeVersion"`
	TargetID     string `json:"targetId"`
}

type FixedPlacementRetiredRoute struct {
	RouteID           string `json:"routeId"`
	RouteVersion      string `json:"routeVersion"`
	RemovedAtRevision string `json:"removedAtRevision"`
	Generation        string `json:"generation"`
	SpecRevision      string `json:"specRevision"`
}

type FixedPlacementRetiredWorkload struct {
	ComponentID       string                      `json:"componentId"`
	ComponentKind     string                      `json:"componentKind"`
	RemovedAtRevision string                      `json:"removedAtRevision"`
	SnapshotID        string                      `json:"placementSnapshotId"`
	Generation        string                      `json:"generation"`
	SpecRevision      string                      `json:"specRevision"`
	TargetID          string                      `json:"targetId"`
	Slots             []FixedPlacementRetiredSlot `json:"slots"`
}

type FixedPlacementRetiredSlot retiredWorkloadSlotIdentity

type fixedPlacement struct {
	address         wireAddress
	readers         map[string]struct{}
	controllers     map[string]struct{}
	targets         []store.FenceTarget
	targetsDigest   string
	targetSet       map[store.FenceTarget]struct{}
	hasWorkloads    bool
	workloadTarget  store.FenceTarget
	jobTarget       store.FenceTarget
	routes          map[selectorRef]store.FenceTarget
	retiredRoutes   map[fixedRetiredRouteKey]store.FenceTarget
	retired         map[fixedRetirementKey]string
	retiredCoverage map[fixedRetirementEpisode]fixedRetirementPlacement
}

type fixedRetiredRouteKey struct {
	Ref               selectorRef `json:"ref"`
	RemovedAtRevision decimal     `json:"removedAtRevision"`
	Generation        decimal     `json:"generation"`
	Revision          decimal     `json:"specRevision"`
}

type fixedRetirementEpisode struct {
	ComponentID       string  `json:"componentId"`
	ComponentKind     string  `json:"componentKind"`
	RemovedAtRevision decimal `json:"removedAtRevision"`
}

type fixedRetirementKey struct {
	Episode    fixedRetirementEpisode `json:"episode"`
	Generation decimal                `json:"generation"`
	Revision   decimal                `json:"specRevision"`
}

type fixedRetirementPlacement struct {
	Target         store.FenceTarget `json:"target"`
	CoverageDigest string            `json:"coverageDigest"`
}

func validFixedPlacementAddress(address wireAddress) bool {
	return referencePattern.MatchString(address.AccountID) && referencePattern.MatchString(address.ProjectID) &&
		applicationIDPattern.MatchString(address.ApplicationID) && environmentIDPattern.MatchString(address.EnvironmentID)
}

func compileFixedPlacement(profiles []FixedPlacementProfile) (map[wireAddress]*fixedPlacement, error) {
	if len(profiles) == 0 {
		return nil, errors.New("fixed placement requires at least one profile")
	}
	policies := make(map[wireAddress]*fixedPlacement, len(profiles))
	for i, profile := range profiles {
		address := wireAddress(profile.Address)
		if !validFixedPlacementAddress(address) {
			return nil, fmt.Errorf("fixed placement profile %d has an invalid address", i)
		}
		if _, exists := policies[address]; exists {
			return nil, fmt.Errorf("fixed placement profile %d repeats an Environment address", i)
		}
		policy, err := compileFixedPlacementProfile(address, profile)
		if err != nil {
			return nil, fmt.Errorf("fixed placement profile %d: %w", i, err)
		}
		policies[address] = policy
	}
	return policies, nil
}

func compileFixedPlacementProfile(address wireAddress, profile FixedPlacementProfile) (*fixedPlacement, error) {
	targets, digest, ok := store.CanonicalFenceTargets(profile.Targets)
	if !ok {
		return nil, errors.New("invalid target inventory")
	}
	readers, ok := fixedPlacementPins(profile.Readers, ownerhttp.ValidPeerURI)
	if !ok {
		return nil, errors.New("invalid reader identities")
	}
	controllers, ok := fixedPlacementPins(profile.Controllers, referencePattern.MatchString)
	if !ok {
		return nil, errors.New("invalid controller identities")
	}
	policy := &fixedPlacement{
		address: address, readers: readers, controllers: controllers,
		targets: targets, targetsDigest: digest, targetSet: make(map[store.FenceTarget]struct{}, len(targets)),
		workloadTarget:  store.FenceTarget{Kind: "workloads", TargetID: profile.WorkloadTargetID},
		jobTarget:       store.FenceTarget{Kind: "jobs", TargetID: profile.JobTargetID},
		routes:          make(map[selectorRef]store.FenceTarget, len(profile.Routes)),
		retiredRoutes:   make(map[fixedRetiredRouteKey]store.FenceTarget, len(profile.RetiredRoutes)),
		retired:         make(map[fixedRetirementKey]string, len(profile.RetiredWorkloads)),
		retiredCoverage: make(map[fixedRetirementEpisode]fixedRetirementPlacement),
	}
	for _, target := range targets {
		policy.targetSet[target] = struct{}{}
		policy.hasWorkloads = policy.hasWorkloads || target.Kind == "workloads"
	}
	if profile.WorkloadTargetID != "" && !policy.hasTarget(policy.workloadTarget) {
		return nil, errors.New("workload target is outside the inventory")
	}
	if profile.JobTargetID != "" && !policy.hasTarget(policy.jobTarget) {
		return nil, errors.New("job target is outside the inventory")
	}
	for i, route := range profile.Routes {
		ref := selectorRef{ID: route.RouteID, Version: route.RouteVersion}
		target := store.FenceTarget{Kind: "routes", TargetID: route.TargetID}
		if _, duplicate := policy.routes[ref]; duplicate || !referencePattern.MatchString(ref.ID) ||
			!referencePattern.MatchString(ref.Version) || !policy.hasTarget(target) {
			return nil, fmt.Errorf("invalid route placement at index %d", i)
		}
		policy.routes[ref] = target
	}
	for i, retired := range profile.RetiredRoutes {
		key := fixedRetiredRouteKey{
			Ref:               selectorRef{ID: retired.RouteID, Version: retired.RouteVersion},
			RemovedAtRevision: fixedPlacementCounter(retired.RemovedAtRevision),
			Generation:        fixedPlacementCounter(retired.Generation),
			Revision:          fixedPlacementCounter(retired.SpecRevision),
		}
		target, known := policy.routes[key.Ref]
		if _, duplicate := policy.retiredRoutes[key]; duplicate || !known || key.Generation == 0 ||
			key.RemovedAtRevision < 2 || key.RemovedAtRevision > key.Revision {
			return nil, fmt.Errorf("invalid retired route placement at index %d", i)
		}
		policy.retiredRoutes[key] = target
	}
	for i, retired := range profile.RetiredWorkloads {
		if !policy.addRetirement(retired) {
			return nil, fmt.Errorf("invalid retired workload placement at index %d", i)
		}
	}
	return policy, nil
}

func fixedPlacementPins(raw []string, valid func(string) bool) (map[string]struct{}, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	pins := make(map[string]struct{}, len(raw))
	for _, id := range raw {
		if _, duplicate := pins[id]; duplicate || !valid(id) {
			return nil, false
		}
		pins[id] = struct{}{}
	}
	return pins, true
}

func (p *fixedPlacement) addRetirement(raw FixedPlacementRetiredWorkload) bool {
	selector := retiredWorkloadSelector{
		ComponentID: raw.ComponentID, ComponentKind: raw.ComponentKind, SnapshotID: raw.SnapshotID,
		RemovedAtRevision: fixedPlacementCounter(raw.RemovedAtRevision),
	}
	key := fixedRetirementKey{
		Episode: fixedRetirementEpisode{
			ComponentID: selector.ComponentID, ComponentKind: selector.ComponentKind, RemovedAtRevision: selector.RemovedAtRevision,
		},
		Generation: fixedPlacementCounter(raw.Generation), Revision: fixedPlacementCounter(raw.SpecRevision),
	}
	target := store.FenceTarget{Kind: "workloads", TargetID: raw.TargetID}
	if _, duplicate := p.retired[key]; duplicate || key.Generation == 0 || !selector.valid(int64(key.Revision)) ||
		!p.hasTarget(target) || raw.Slots == nil || len(raw.Slots) > maxWorkloadRetirementSlots {
		return false
	}
	slots := make([]retiredWorkloadSlotIdentity, len(raw.Slots))
	for i, slot := range raw.Slots {
		if !p.hasTarget(store.FenceTarget{Kind: "workloads", TargetID: slot.TargetID}) {
			return false
		}
		slots[i] = retiredWorkloadSlotIdentity(slot)
	}
	slices.SortFunc(slots, compareRetiredWorkloadSlotIdentities)
	digest, err := retiredWorkloadIdentitiesDigest(slots)
	if err != nil {
		return false
	}
	placement := fixedRetirementPlacement{Target: target, CoverageDigest: digest}
	if previous, exists := p.retiredCoverage[key.Episode]; exists && previous != placement {
		return false
	}
	p.retiredCoverage[key.Episode] = placement
	p.retired[key] = selector.SnapshotID
	return true
}

func fixedPlacementCounter(raw string) decimal {
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value <= 0 || strconv.FormatInt(value, 10) != raw {
		return 0
	}
	return decimal(value)
}

func (p *fixedPlacement) canRead(peer string) bool {
	_, ok := p.readers[peer]
	return ok
}

func (p *fixedPlacement) hasTarget(target store.FenceTarget) bool {
	_, ok := p.targetSet[target]
	return ok
}

func (p *fixedPlacement) coversGeneration(generation *assignmentGeneration) bool {
	if generation == nil {
		return true
	}
	for _, target := range generation.Targets {
		if !p.hasTarget(target) {
			return false
		}
	}
	return true
}

func (p *fixedPlacement) coversDesired(desired *assignmentDesired) bool {
	if desired == nil {
		return true
	}
	for _, component := range desired.Components {
		switch component.Kind {
		case "web", "worker":
			if p.workloadTarget.TargetID == "" {
				return false
			}
		case "job":
			if p.jobTarget.TargetID == "" {
				return false
			}
		default:
			return false
		}
		if component.Route != nil {
			if _, known := p.routes[*component.Route]; !known {
				return false
			}
		}
	}
	return true
}

func (p *fixedPlacement) plan(scope assignmentPlanScope, state assignmentPlanState) (string, []store.FenceTarget, bool) {
	if _, allowed := p.controllers[scope.ControllerSubjectID]; !allowed || scope.Address != p.address ||
		!p.coversGeneration(state.Latest) || !p.coversGeneration(state.Active) || !p.coversDesired(state.Desired) {
		return "", nil, false
	}
	// План сохраняет прежнего владельца, чтобы GetTarget мог показать
	// снятие раньше публикации отдельной области read-back.
	for _, route := range state.RouteRetirements {
		if _, known := p.routes[selectorRef{ID: route.RouteID, Version: route.RouteVersion}]; !known {
			return "", nil, false
		}
	}
	if (len(state.WorkloadRetirements) > 0 || state.MoreWorkloadRetirements) && !p.hasWorkloads {
		return "", nil, false
	}

	// Полный инвентарь сохраняется после снятия компонентов и смены
	// назначения, включая цели за пределами переданной страницы снятий.
	outcome := "complete"
	if scope.PinnedTargetsDigest != "" && scope.PinnedTargetsDigest != p.targetsDigest {
		outcome = "outdated"
	}
	return outcome, slices.Clone(p.targets), true
}

func (p *fixedPlacement) resolve(scope wireScope, item statusevidence.ReadItem) (store.FenceTarget, string, bool) {
	if scope.Address != p.address || scope.ProtectedTargetsDigest != p.targetsDigest {
		return store.FenceTarget{}, "", false
	}
	switch item.Kind {
	case statusevidence.KindInstances:
		if p.workloadTarget.TargetID != "" {
			return p.workloadTarget, "", true
		}
	case statusevidence.KindJob:
		if p.jobTarget.TargetID != "" {
			return p.jobTarget, "", true
		}
	case statusevidence.KindRoute:
		target, ok := p.routes[selectorRef{ID: item.RouteID, Version: item.RouteVersion}]
		return target, "", ok
	case statusevidence.KindRetiredRoute:
		key := fixedRetiredRouteKey{
			Ref:               selectorRef{ID: item.RouteID, Version: item.RouteVersion},
			RemovedAtRevision: decimal(item.RemovedAtRevision),
			Generation:        scope.AssignmentGeneration,
			Revision:          scope.SpecRevision,
		}
		target, ok := p.retiredRoutes[key]
		return target, "", ok
	case statusevidence.KindRetiredWorkload:
		key := fixedRetirementKey{
			Episode: fixedRetirementEpisode{
				ComponentID: item.ComponentID, ComponentKind: item.ComponentKind,
				RemovedAtRevision: decimal(item.RemovedAtRevision),
			},
			Generation: scope.AssignmentGeneration, Revision: scope.SpecRevision,
		}
		if snapshot, ok := p.retired[key]; ok && snapshot == item.SnapshotID {
			placement := p.retiredCoverage[key.Episode]
			return placement.Target, placement.CoverageDigest, true
		}
	}
	return store.FenceTarget{}, "", false
}
