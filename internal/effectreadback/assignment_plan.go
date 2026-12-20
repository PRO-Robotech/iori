// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const assignmentPlanPath = "/v1/plan-assignment"

var errAssignmentPlan = errors.New("effect assignment plan is unavailable")

// AssignmentPlanner checks the inventory from the configured placement authority.
type AssignmentPlanner struct {
	installation    string
	post            placementPost
	catalogue       map[store.FenceTarget]struct{}
	initialWorkload *initialWorkloadPlacement
}

var _ service.AssignmentPlanAuthority = (*AssignmentPlanner)(nil)

type assignmentPlanScope struct {
	InstallationID      string      `json:"installationId"`
	Address             wireAddress `json:"address"`
	ControllerSubjectID string      `json:"controllerSubjectId"`
	Generation          decimal     `json:"generation"`
	SpecRevision        decimal     `json:"specRevision"`
	PinnedTargetsDigest string      `json:"pinnedTargetsDigest,omitempty"`
}

type assignmentPlanState struct {
	Desired                 *assignmentDesired             `json:"desired,omitempty"`
	Latest                  *assignmentGeneration          `json:"latest,omitempty"`
	Active                  *assignmentGeneration          `json:"active,omitempty"`
	RouteRetirements        []assignmentRetirement         `json:"routeRetirements"`
	WorkloadRetirements     []assignmentWorkloadRetirement `json:"workloadRetirements,omitempty"`
	MoreWorkloadRetirements bool                           `json:"moreWorkloadRetirements,omitempty"`
}

type assignmentDesired struct {
	Digest     string                `json:"digest"`
	Components []assignmentComponent `json:"components"`
}

type assignmentComponent struct {
	ComponentID string       `json:"componentId"`
	Kind        string       `json:"kind"`
	Route       *selectorRef `json:"route,omitempty"`
	RunKey      string       `json:"runKey,omitempty"`
}

type assignmentGeneration struct {
	Generation          decimal             `json:"generation"`
	ControllerSubjectID string              `json:"controllerSubjectId"`
	Targets             []store.FenceTarget `json:"targets"`
	TargetsDigest       string              `json:"targetsDigest"`
}

type assignmentRetirement struct {
	RouteID           string  `json:"routeId"`
	RouteVersion      string  `json:"routeVersion"`
	RemovedAtRevision decimal `json:"removedAtRevision"`
}

type assignmentWorkloadRetirement struct {
	ComponentID       string  `json:"componentId"`
	ComponentKind     string  `json:"componentKind"`
	RemovedAtRevision decimal `json:"removedAtRevision"`
}

type assignmentPlanRequest struct {
	Version     int                 `json:"version"`
	RequestID   string              `json:"requestId"`
	Scope       assignmentPlanScope `json:"scope"`
	State       assignmentPlanState `json:"state"`
	StateDigest string              `json:"stateDigest"`
}

type assignmentPlanResponse struct {
	Version     int                      `json:"version"`
	RequestID   string                   `json:"requestId"`
	Scope       assignmentPlanReplyScope `json:"scope"`
	StateDigest string                   `json:"stateDigest"`
	Outcome     string                   `json:"outcome"`
	Targets     []store.FenceTarget      `json:"targets"`
}

type assignmentPlanReplyScope struct {
	InstallationID      string      `json:"installationId"`
	Address             wireAddress `json:"address"`
	ControllerSubjectID string      `json:"controllerSubjectId"`
	Generation          decimal     `json:"generation"`
	SpecRevision        *decimal    `json:"specRevision"`
	PinnedTargetsDigest *string     `json:"pinnedTargetsDigest,omitempty"`
}

func (reply assignmentPlanReplyScope) matches(request assignmentPlanScope) bool {
	if reply.InstallationID != request.InstallationID || reply.Address != request.Address ||
		reply.ControllerSubjectID != request.ControllerSubjectID || reply.Generation != request.Generation ||
		reply.SpecRevision == nil || *reply.SpecRevision != request.SpecRevision {
		return false
	}
	if request.PinnedTargetsDigest == "" {
		return reply.PinnedTargetsDigest == nil
	}
	return reply.PinnedTargetsDigest != nil && *reply.PinnedTargetsDigest == request.PinnedTargetsDigest
}

// NewAssignmentPlanner pins the read-only owner endpoint and local target catalogue.
func NewAssignmentPlanner(installation string, config ownerhttp.Config, catalogue []store.FenceTarget) (*AssignmentPlanner, error) {
	if config.Timeout == 0 {
		config.Timeout = 2 * time.Second
	}
	if !wireIDPattern.MatchString(installation) || config.Timeout < 0 || config.Timeout > 3*time.Second {
		return nil, errors.New("invalid effect assignment planner configuration")
	}
	installed, err := assignmentTargetCatalogue(catalogue)
	if err != nil {
		return nil, err
	}
	config.Path = assignmentPlanPath
	config.RequestLimit, config.ResponseLimit = maxOwnerBodyBytes, maxOwnerBodyBytes
	owner, err := ownerhttp.New(config)
	if err != nil {
		return nil, err
	}
	return &AssignmentPlanner{installation: installation, post: owner.Post, catalogue: installed}, nil
}

func assignmentTargetCatalogue(catalogue []store.FenceTarget) (map[store.FenceTarget]struct{}, error) {
	targets, ok := store.SortedFenceTargets(catalogue)
	if !ok || len(targets) == 0 {
		return nil, errors.New("invalid effect assignment planner configuration")
	}
	installed := make(map[store.FenceTarget]struct{}, len(targets))
	for _, target := range targets {
		installed[target] = struct{}{}
	}
	return installed, nil
}

func (c *AssignmentPlanner) PlanAssignment(ctx context.Context, query service.AssignmentPlanQuery) (service.AssignmentPlan, error) {
	if c == nil || ctx.Err() != nil {
		return service.AssignmentPlan{}, errAssignmentPlan
	}
	if c.initialWorkload != nil && c.initialWorkload.appliesToPlan(query) {
		return c.initialWorkload.planAssignment(ctx, c.installation, query)
	}
	if c.post == nil {
		return service.AssignmentPlan{}, errAssignmentPlan
	}
	scope, ok := assignmentScope(c.installation, query)
	if !ok {
		return service.AssignmentPlan{}, errAssignmentPlan
	}
	state, ok := projectAssignmentState(query)
	if !ok {
		return service.AssignmentPlan{}, errAssignmentPlan
	}
	stateJSON, err := json.Marshal(state)
	if err != nil {
		return service.AssignmentPlan{}, errAssignmentPlan
	}
	digest, err := assignmentDigest(stateJSON)
	if err != nil {
		return service.AssignmentPlan{}, errAssignmentPlan
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return service.AssignmentPlan{}, errAssignmentPlan
	}
	packet := assignmentPlanRequest{Version: 1, RequestID: id.String(), Scope: scope, State: state, StateDigest: digest}
	payload, err := json.Marshal(packet)
	if err != nil {
		return service.AssignmentPlan{}, errAssignmentPlan
	}
	raw, err := c.post(ctx, payload)
	if err != nil {
		return service.AssignmentPlan{}, errAssignmentPlan
	}

	var response assignmentPlanResponse
	if decodeObject(raw, &response) != nil || response.Version != packet.Version || response.RequestID != packet.RequestID ||
		!response.Scope.matches(packet.Scope) || response.StateDigest != packet.StateDigest || len(response.Targets) > store.MaxFenceTargets ||
		ctx.Err() != nil {
		return service.AssignmentPlan{}, errAssignmentPlan
	}
	targets, ok := store.SortedFenceTargets(response.Targets)
	recheck := query.PinnedTargetsDigest != ""
	if !ok || (response.Outcome != "complete" && response.Outcome != "outdated") ||
		(!recheck && (response.Outcome != "complete" || len(targets) == 0 || !c.allInstalled(targets))) {
		return service.AssignmentPlan{}, errAssignmentPlan
	}
	outdated := recheck && (response.Outcome == "outdated" || !c.allInstalled(targets) || !c.allInstalled(state.Latest.Targets))
	return service.AssignmentPlan{
		Address: query.Address, ControllerSubjectID: query.ControllerSubjectID,
		Generation: query.Generation, Revision: query.Revision, Targets: targets, Outdated: outdated,
	}, nil
}

func (p *initialWorkloadPlacement) appliesToPlan(query service.AssignmentPlanQuery) bool {
	address := wireAddress(query.Address)
	if p.applies(address) {
		return true
	}
	if !p.config.InstallationProjects || p.exact[address] != nil {
		return false
	}
	if query.Latest == nil {
		return query.ControllerSubjectID == p.config.ControllerID && query.Generation == 1 && (query.Revision == 0 ||
			(p.jobTarget.TargetID != "" && store.InitialJobComponent(query.Current) != ""))
	}
	return query.Latest.ControllerHomeAccountID == p.config.AccountID
}

func (p *initialWorkloadPlacement) planAssignment(ctx context.Context, installation string, query service.AssignmentPlanQuery) (service.AssignmentPlan, error) {
	scope, ok := assignmentScope(installation, query)
	if !ok {
		return service.AssignmentPlan{}, errAssignmentPlan
	}
	state, ok := projectAssignmentState(query)
	if !ok || !validPlacementAssignmentState(state, scope) {
		return service.AssignmentPlan{}, errAssignmentPlan
	}
	if (query.Latest != nil && query.Latest.InitialJobComponent != "") ||
		(query.Latest == nil && query.Revision > 0 && p.jobTarget.TargetID != "") {
		return p.planInitialJob(ctx, query)
	}
	if scope.PinnedTargetsDigest == "" {
		if scope.Generation != 1 || scope.SpecRevision != 0 || scope.ControllerSubjectID != p.config.ControllerID {
			return service.AssignmentPlan{}, errAssignmentPlan
		}
	} else if scope.Generation != 1 || !query.Latest.InitialWorkloadPlacement {
		return service.AssignmentPlan{}, errAssignmentPlan
	}

	plan := service.AssignmentPlan{
		Address: query.Address, ControllerSubjectID: query.ControllerSubjectID, Generation: query.Generation, Revision: query.Revision,
		InitialWorkloadPlacement: true,
	}
	if query.Address.AccountID != p.config.AccountID {
		plan.ControllerHomeAccountID = p.config.AccountID
	}
	if scope.PinnedTargetsDigest != "" && (scope.PinnedTargetsDigest != p.policy.targetsDigest ||
		query.Latest.ControllerHomeAccountID != plan.ControllerHomeAccountID ||
		scope.ControllerSubjectID != p.config.ControllerID || !p.policy.coversDesired(state.Desired) ||
		len(state.RouteRetirements) != 0 || len(state.WorkloadRetirements) != 0 || state.MoreWorkloadRetirements) {
		plan.Outdated = true
		plan.Targets = []store.FenceTarget{}
		return plan, nil
	}
	available, err := p.config.ControllerAvailable(ctx)
	if err != nil || !available || ctx.Err() != nil {
		return service.AssignmentPlan{}, errAssignmentPlan
	}
	plan.Targets = slices.Clone(p.policy.targets)
	return plan, nil
}

func (c *AssignmentPlanner) allInstalled(targets []store.FenceTarget) bool {
	for _, target := range targets {
		if _, known := c.catalogue[target]; !known {
			return false
		}
	}
	return true
}

func assignmentScope(installation string, query service.AssignmentPlanQuery) (assignmentPlanScope, bool) {
	address := query.Address
	if query.Generation <= 0 || query.Revision < 0 || !referencePattern.MatchString(query.ControllerSubjectID) ||
		!referencePattern.MatchString(address.AccountID) || !referencePattern.MatchString(address.ProjectID) ||
		!applicationIDPattern.MatchString(address.ApplicationID) || !environmentIDPattern.MatchString(address.EnvironmentID) {
		return assignmentPlanScope{}, false
	}
	if query.PinnedTargetsDigest != "" {
		if query.Latest == nil || query.Generation != query.Latest.Generation ||
			query.ControllerSubjectID != query.Latest.ControllerSubjectID || query.PinnedTargetsDigest != query.Latest.TargetsDigest {
			return assignmentPlanScope{}, false
		}
	} else {
		var latest int64
		if query.Latest != nil {
			latest = query.Latest.Generation
		}
		if latest == math.MaxInt64 || query.Generation != latest+1 {
			return assignmentPlanScope{}, false
		}
	}
	return assignmentPlanScope{
		InstallationID: installation,
		Address: wireAddress{AccountID: address.AccountID, ProjectID: address.ProjectID,
			ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID},
		ControllerSubjectID: query.ControllerSubjectID, Generation: decimal(query.Generation), SpecRevision: decimal(query.Revision),
		PinnedTargetsDigest: query.PinnedTargetsDigest,
	}, true
}

func projectAssignmentState(query service.AssignmentPlanQuery) (assignmentPlanState, bool) {
	desired, ok := projectAssignmentDesired(query.Current, query.Revision)
	if !ok {
		return assignmentPlanState{}, false
	}
	latest, ok := projectAssignmentGeneration(query.Latest)
	if !ok {
		return assignmentPlanState{}, false
	}
	active, ok := projectAssignmentGeneration(query.Active)
	if !ok || (active != nil && (latest == nil || active.Generation > latest.Generation ||
		(active.Generation == latest.Generation && (active.ControllerSubjectID != latest.ControllerSubjectID ||
			active.TargetsDigest != latest.TargetsDigest || !slices.Equal(active.Targets, latest.Targets))))) {
		return assignmentPlanState{}, false
	}
	if len(query.RouteRetirements) > store.MaxRouteRetirements ||
		!store.ValidWorkloadRetirements(query.WorkloadRetirements, query.MoreWorkloadRetirements, query.Revision) {
		return assignmentPlanState{}, false
	}
	retirements := make([]assignmentRetirement, 0, len(query.RouteRetirements))
	seen := make(map[selectorRef]struct{}, len(query.RouteRetirements))
	for _, item := range query.RouteRetirements {
		ref := selectorRef{ID: item.RouteID, Version: item.RouteVersion}
		_, duplicate := seen[ref]
		if duplicate || !referencePattern.MatchString(ref.ID) || !referencePattern.MatchString(ref.Version) ||
			item.RemovedAtRevision <= 0 || item.RemovedAtRevision > query.Revision {
			return assignmentPlanState{}, false
		}
		seen[ref] = struct{}{}
		retirements = append(retirements, assignmentRetirement{
			RouteID: ref.ID, RouteVersion: ref.Version, RemovedAtRevision: decimal(item.RemovedAtRevision),
		})
	}
	workloadRetirements := make([]assignmentWorkloadRetirement, len(query.WorkloadRetirements))
	for i, item := range query.WorkloadRetirements {
		workloadRetirements[i] = assignmentWorkloadRetirement{
			ComponentID: item.ComponentID, ComponentKind: item.ComponentKind, RemovedAtRevision: decimal(item.RemovedAtRevision),
		}
	}
	return assignmentPlanState{
		Desired: desired, Latest: latest, Active: active, RouteRetirements: retirements,
		WorkloadRetirements: workloadRetirements, MoreWorkloadRetirements: query.MoreWorkloadRetirements,
	}, true
}

func projectAssignmentGeneration(record *store.AssignmentRecord) (*assignmentGeneration, bool) {
	if record == nil {
		return nil, true
	}
	targets, digest, ok := store.CanonicalFenceTargets(record.Targets)
	if !ok || digest != record.TargetsDigest || !slices.Equal(record.Targets, targets) ||
		record.Generation <= 0 || !referencePattern.MatchString(record.ControllerSubjectID) {
		return nil, false
	}
	return &assignmentGeneration{
		Generation: decimal(record.Generation), ControllerSubjectID: record.ControllerSubjectID, Targets: targets, TargetsDigest: digest,
	}, true
}

func projectAssignmentDesired(snapshot *store.Snapshot, revision int64) (*assignmentDesired, bool) {
	if revision == 0 {
		return nil, snapshot == nil
	}
	if snapshot == nil || snapshot.Revision != revision || len(snapshot.Spec) > maxOwnerBodyBytes {
		return nil, false
	}
	digest, err := assignmentDigest(snapshot.Spec)
	if err != nil || digest != snapshot.Digest {
		return nil, false
	}
	var declaration ioriv1.ApplicationSpec
	if err := protojson.Unmarshal(snapshot.Spec, &declaration); err != nil ||
		len(declaration.GetComponents()) == 0 || len(declaration.GetComponents()) > 32 {
		return nil, false
	}
	switch declaration.GetSchemaVersion() {
	case "1":
		if len(declaration.GetDatabaseRequests()) != 0 {
			return nil, false
		}
	case "2":
		if snapshot.NormalizationVersion != spec.Version4 {
			return nil, false
		}
		normalized, err := spec.NormalizeV1(&declaration, snapshot.NormalizationVersion)
		if err != nil || normalized.Digest != digest {
			return nil, false
		}
	default:
		return nil, false
	}
	// Placement remains a projection of the workload. The full declaration
	// digest still commits to any database request accepted in this revision.
	desired := &assignmentDesired{Digest: digest, Components: make([]assignmentComponent, 0, len(declaration.GetComponents()))}
	seen := make(map[string]struct{}, len(declaration.GetComponents()))
	routes := make(map[string]struct{})
	for _, source := range declaration.GetComponents() {
		item := assignmentComponent{ComponentID: source.GetComponentId(), Kind: source.GetKind(), RunKey: source.GetRunKey()}
		if _, duplicate := seen[item.ComponentID]; duplicate || !componentIDPattern.MatchString(item.ComponentID) {
			return nil, false
		}
		seen[item.ComponentID] = struct{}{}
		if route := source.GetRoute(); route != nil {
			if _, duplicate := routes[route.GetId()]; duplicate || item.Kind != "web" ||
				!referencePattern.MatchString(route.GetId()) || !referencePattern.MatchString(route.GetVersion()) {
				return nil, false
			}
			routes[route.GetId()] = struct{}{}
			item.Route = &selectorRef{ID: route.GetId(), Version: route.GetVersion()}
		}
		switch item.Kind {
		case "job":
			if !referencePattern.MatchString(item.RunKey) {
				return nil, false
			}
		case "web", "worker":
			if source.RunKey != nil {
				return nil, false
			}
		default:
			return nil, false
		}
		desired.Components = append(desired.Components, item)
	}
	return desired, true
}

func assignmentDigest(raw []byte) (string, error) {
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}
