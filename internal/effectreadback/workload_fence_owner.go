// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// NewWorkloadFenceOwner serves the protected fence for one exact installed
// workload target. The listener must require and verify client certificates.
func NewWorkloadFenceOwner(readers []WorkloadPlanPeer, owner *workloadfence.Owner, timeout time.Duration) (http.Handler, error) {
	return NewWorkloadFenceOwnerWithRetirements(readers, owner, timeout, nil)
}

// NewInstallationOpenWorkloadFenceHandler authorizes only installed service
// identities, for one installation and one native workload target. The
// reader resolves tenant coordinates against its private journal.
func NewInstallationOpenWorkloadFenceHandler(callerURIs []string, reader *workloadfence.OpenFenceReader,
	timeout time.Duration,
) (http.Handler, error) {
	if reader == nil || len(callerURIs) == 0 ||
		timeout <= 0 || timeout > 3*time.Second {
		return nil, errOwnerConfig
	}
	key := reader.Key()
	peers := make(map[string]*workloadAccess, len(callerURIs))
	for _, uri := range callerURIs {
		if !validOwnerPeerURI(uri) || peers[uri] != nil {
			return nil, errOwnerConfig
		}
		peers[uri] = &workloadAccess{installation: key.InstallationID, callerURI: uri}
	}
	handler := workloadFenceOwner{
		key: key, observe: reader.Observe, allows: reader.AllowsAddress, fencePeers: peers,
	}
	return workloadAuthorityHandler(workloadReadbackPath, timeout, peers, handler.read), nil
}

// WorkloadRetirementReadConfig binds explicit retirement readers to the
// installed component and the controller identity verified by the owner.
type WorkloadRetirementReadConfig struct {
	Readers      []WorkloadPlanPeer
	ControllerID string
	ComponentID  string
	Runtime      *WorkloadRetirementRuntimeClient
}

// InstalledDeploymentReadConfig grants one component's ordinary command
// selector to explicitly listed Iori status reader identities.
type InstalledDeploymentReadConfig struct {
	Readers      []WorkloadPlanPeer
	ControllerID string
	ComponentID  string
}

// NewWorkloadFenceOwnerWithRetirements optionally serves retirement evidence
// for the one pinned Deployment. The same verified mTLS listener serves both
// kinds, with independently configured reader scopes.
func NewWorkloadFenceOwnerWithRetirements(readers []WorkloadPlanPeer, owner *workloadfence.Owner,
	timeout time.Duration, retirement *WorkloadRetirementReadConfig) (http.Handler, error) {
	return NewWorkloadFenceOwnerWithReads(readers, owner, timeout, retirement, nil)
}

// NewWorkloadFenceOwnerWithReads adds narrowly authorized read capabilities
// for the installed workload. Command readers use a distinct mTLS identity.
func NewWorkloadFenceOwnerWithReads(readers []WorkloadPlanPeer, owner *workloadfence.Owner,
	timeout time.Duration, retirement *WorkloadRetirementReadConfig, installed *InstalledDeploymentReadConfig) (http.Handler, error) {
	if owner == nil || len(readers) == 0 {
		return nil, errOwnerConfig
	}
	if timeout == 0 {
		timeout = 2 * time.Second
	}
	handler, err := newWorkloadFenceReader(readers, owner.Key(), owner.Observe, timeout)
	if err != nil {
		return nil, err
	}
	handler.owner = owner
	scope, key := handler.pinned, handler.key
	peers := make(map[string]*workloadAccess, len(handler.fencePeers))
	for uri, access := range handler.fencePeers {
		peers[uri] = access
	}
	if retirement != nil {
		if len(retirement.Readers) == 0 || retirement.Runtime == nil || retirement.Runtime.owner == nil ||
			!componentIDPattern.MatchString(retirement.ComponentID) ||
			!referencePattern.MatchString(retirement.ControllerID) {
			return nil, errOwnerConfig
		}
		retirementPeers, err := compileFenceReaders(scope, key.TargetID, timeout, retirement.Readers)
		if err != nil {
			return nil, err
		}
		for uri, access := range retirementPeers {
			peers[uri] = access
		}
		handler.retirementPeers = retirementPeers
		handler.controllerID = retirement.ControllerID
		handler.componentID = retirement.ComponentID
		handler.runtime = retirement.Runtime
	}
	if installed != nil {
		if len(installed.Readers) == 0 || !componentIDPattern.MatchString(installed.ComponentID) ||
			!referencePattern.MatchString(installed.ControllerID) {
			return nil, errOwnerConfig
		}
		installedPeers, err := compileFenceReaders(scope, key.TargetID, timeout, installed.Readers)
		if err != nil {
			return nil, err
		}
		for uri, access := range installedPeers {
			if peers[uri] != nil {
				return nil, errOwnerConfig
			}
			peers[uri] = access
		}
		handler.installedPeers = installedPeers
		handler.installedComponent = installed.ComponentID
		handler.installedController = installed.ControllerID
	}
	return workloadAuthorityHandler(workloadReadbackPath, timeout, peers, handler.read), nil
}

func newWorkloadFenceReader(readers []WorkloadPlanPeer, key workloadfence.Key,
	observe func(context.Context, workloadfence.Pair) (workloadfence.Observation, error), timeout time.Duration,
) (workloadFenceOwner, error) {
	if len(readers) == 0 || timeout <= 0 {
		return workloadFenceOwner{}, errOwnerConfig
	}
	scope := wireScope{InstallationID: key.InstallationID,
		Address: wireAddress{AccountID: key.Address.AccountID, ProjectID: key.Address.ProjectID,
			ApplicationID: key.Address.ApplicationID, EnvironmentID: key.Address.EnvironmentID}}
	peers, err := compileFenceReaders(scope, key.TargetID, timeout, readers)
	if err != nil {
		return workloadFenceOwner{}, err
	}
	return workloadFenceOwner{key: key, pinned: scope, fencePeers: peers,
		allows: func(address store.Address) bool { return address == key.Address },
		observe: func(ctx context.Context, _ store.Address, pair workloadfence.Pair) (workloadfence.Observation, error) {
			return observe(ctx, pair)
		}}, nil
}

func compileFenceReaders(scope wireScope, target string, timeout time.Duration, readers []WorkloadPlanPeer) (map[string]*workloadAccess, error) {
	peers := make(map[string]*workloadAccess, len(readers))
	for _, peer := range readers {
		access, err := compileWorkloadAccess(WorkloadOwnerConfig{InstallationID: scope.InstallationID,
			CallerURI: peer.PeerURI, Scopes: peer.Scopes, Timeout: timeout})
		if err != nil || peers[peer.PeerURI] != nil || !access.allows(scope, target) {
			return nil, errOwnerConfig
		}
		peers[peer.PeerURI] = access
	}
	return peers, nil
}

type workloadFenceOwner struct {
	owner                     *workloadfence.Owner
	key                       workloadfence.Key
	observe                   func(context.Context, store.Address, workloadfence.Pair) (workloadfence.Observation, error)
	allows                    func(store.Address) bool
	pinned                    wireScope
	fencePeers                map[string]*workloadAccess
	retirementPeers           map[string]*workloadAccess
	controllerID, componentID string
	runtime                   *WorkloadRetirementRuntimeClient
	installedPeers            map[string]*workloadAccess
	installedComponent        string
	installedController       string
}

func (o workloadFenceOwner) read(ctx context.Context, w http.ResponseWriter, access *workloadAccess, body []byte) {
	var packet struct {
		Version   int    `json:"version"`
		RequestID string `json:"requestId"`
		Scope     struct {
			InstallationID         string      `json:"installationId"`
			Address                wireAddress `json:"address"`
			AssignmentGeneration   decimal     `json:"assignmentGeneration"`
			SpecRevision           *decimal    `json:"specRevision"`
			ProtectedTargetsDigest string      `json:"protectedTargetsDigest"`
		} `json:"scope"`
		Items []workloadReadItem `json:"items"`
	}
	if decodeObject(body, &packet) != nil || packet.Version != 1 || !wireIDPattern.MatchString(packet.RequestID) ||
		packet.Scope.SpecRevision == nil || len(packet.Items) == 0 || len(packet.Items) > maxBatchItems {
		http.Error(w, "invalid fence request", http.StatusBadRequest)
		return
	}
	input := packet.Scope
	scope := wireScope{InstallationID: input.InstallationID, Address: input.Address,
		AssignmentGeneration: input.AssignmentGeneration, SpecRevision: *input.SpecRevision,
		ProtectedTargetsDigest: input.ProtectedTargetsDigest}
	address := store.Address{AccountID: scope.Address.AccountID, ProjectID: scope.Address.ProjectID,
		ApplicationID: scope.Address.ApplicationID, EnvironmentID: scope.Address.EnvironmentID}
	if scope.InstallationID != o.key.InstallationID || !o.allows(address) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	report := statusevidence.Scope{Address: address,
		AssignmentGeneration: int64(scope.AssignmentGeneration), SpecRevision: int64(scope.SpecRevision),
		ProtectedTargetsDigest: scope.ProtectedTargetsDigest}
	if _, err := newWireFenceScope(scope.InstallationID, report); err != nil {
		http.Error(w, "invalid fence request", http.StatusBadRequest)
		return
	}
	response := wireResponse{Version: 1, RequestID: packet.RequestID, Scope: scope,
		Results: make([]wireResult, 0, len(packet.Items))}
	ids := make(map[string]struct{}, len(packet.Items))
	retirements := make([]retiredWorkloadSelector, len(packet.Items))
	installed := make([]installedDeploymentSelector, len(packet.Items))
	pinnedTarget := store.FenceTarget{Kind: "workloads", TargetID: o.key.TargetID}
	fenceRequested := false
	for i, item := range packet.Items {
		if item.Target != pinnedTarget {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		_, duplicate := ids[item.ItemID]
		if duplicate || !wireIDPattern.MatchString(item.ItemID) {
			http.Error(w, "invalid fence request", http.StatusBadRequest)
			return
		}
		ids[item.ItemID] = struct{}{}
		switch item.Kind {
		case "fence":
			var selector struct{}
			if decodeObject(item.Selector, &selector) != nil {
				http.Error(w, "invalid fence request", http.StatusBadRequest)
				return
			}
			if o.fencePeers[access.callerURI] == nil {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			fenceRequested = true
		case statusevidence.KindRetiredWorkload:
			selector := &retirements[i]
			if decodeObject(item.Selector, selector) != nil || !selector.valid(report.SpecRevision) {
				http.Error(w, "invalid retirement request", http.StatusBadRequest)
				return
			}
			if o.retirementPeers[access.callerURI] == nil || selector.ComponentID != o.componentID {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		case installedDeploymentKind:
			selector := &installed[i]
			if decodeObject(item.Selector, selector) != nil || !selector.valid() || report.SpecRevision < 1 {
				http.Error(w, "invalid deployment command request", http.StatusBadRequest)
				return
			}
			if o.installedPeers[access.callerURI] == nil || selector.ComponentID != o.installedComponent ||
				selector.ControllerID != o.installedController {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		default:
			http.Error(w, "invalid fence request", http.StatusBadRequest)
			return
		}
		response.Results = append(response.Results, wireResult{ItemID: item.ItemID, Target: item.Target, Kind: item.Kind,
			Result: statusevidence.Unavailable})
	}
	pair := workloadfence.Pair{Generation: report.AssignmentGeneration, Revision: report.SpecRevision, TargetsDigest: report.ProtectedTargetsDigest}
	var fenceValue *wireValue
	if fenceRequested {
		fenceValue = o.observeFence(ctx, address, pair)
	}
	results := make(map[retiredWorkloadSelector]*wireValue)
	installedResults := make(map[installedDeploymentSelector]*wireValue)
	for i, result := range response.Results {
		var value *wireValue
		switch result.Kind {
		case "fence":
			value = fenceValue
		case installedDeploymentKind:
			selector := installed[i]
			var known bool
			value, known = installedResults[selector]
			if !known {
				value = o.observeInstalledDeployment(ctx, pair, selector)
				installedResults[selector] = value
			}
		case statusevidence.KindRetiredWorkload:
			selector := retirements[i]
			var known bool
			value, known = results[selector]
			if !known {
				value = o.observeRetirement(ctx, scope, pair, pinnedTarget, selector)
				results[selector] = value
			}
		}
		if value != nil {
			response.Results[i].Result, response.Results[i].Value = statusevidence.Confirmed, value
		}
	}
	payload, err := json.Marshal(response)
	if err != nil || ctx.Err() != nil {
		planOwnerUnavailable(w)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(payload)
}

func (o workloadFenceOwner) observeFence(ctx context.Context, address store.Address, pair workloadfence.Pair) *wireValue {
	observation, err := o.observe(ctx, address, pair)
	if err != nil {
		return nil
	}
	revision, unresolved := decimal(pair.Revision), 0
	fence := profileFenceData{InstalledFence: fenceData{Generation: decimal(pair.Generation), Revision: &revision},
		State: string(observation.State), InventoryDigest: observation.InventoryDigest, UnresolvedCount: &unresolved}
	if observation.WorkloadIdentity != (workloadfence.WorkloadIdentity{}) {
		if !observation.WorkloadIdentity.Valid() {
			return nil
		}
		fence.WorkloadIdentity = &observation.WorkloadIdentity
	}
	data, err := json.Marshal(fence)
	if err != nil {
		return nil
	}
	return &wireValue{SnapshotID: observation.SnapshotID, MeasuredAt: timestamp{observation.MeasuredAt},
		ReadAt: timestamp{observation.ReadAt}, Data: data}
}

func (o workloadFenceOwner) observeRetirement(ctx context.Context, scope wireScope, pair workloadfence.Pair,
	target store.FenceTarget, selector retiredWorkloadSelector) *wireValue {
	first, err := o.owner.Current(ctx)
	if err != nil || first.Pair != pair || first.State != workloadfence.Open {
		return nil
	}
	episode := store.WorkloadRetirement{ComponentID: selector.ComponentID, ComponentKind: selector.ComponentKind,
		RemovedAtRevision: int64(selector.RemovedAtRevision)}
	observation, err := o.owner.ObserveRetirement(ctx, workloadfence.WorkRequest{ControllerIdentity: o.controllerID,
		ComponentID: o.componentID, Pair: pair, Retire: true, Retirement: &episode})
	if err != nil {
		return nil
	}
	slots := []retiredWorkloadSlotData{{TargetID: target.TargetID, ClusterID: observation.Object.ClusterID,
		NamespaceUID: observation.Object.NamespaceUID, DeploymentUID: observation.Object.UID, Disposition: "drained"}}
	proof, err := o.runtime.confirm(ctx, retirementRuntimeRequest{Scope: scope, Target: target, Selector: selector,
		Slot: retiredWorkloadSlotIdentity{TargetID: target.TargetID, ClusterID: observation.Object.ClusterID,
			NamespaceUID: observation.Object.NamespaceUID, DeploymentUID: observation.Object.UID},
		CommandID: observation.CommandID})
	if err != nil {
		return nil
	}
	last, err := o.owner.Current(ctx)
	if err != nil || last != first || ctx.Err() != nil {
		return nil
	}
	readAt := time.Now().UTC()
	if readAt.Before(observation.ReadAt) {
		readAt = observation.ReadAt
	}
	if readAt.Before(proof.ReadAt.Time) {
		readAt = proof.ReadAt.Time
	}
	measuredAt := observation.MeasuredAt
	if proof.MeasuredAt.Before(measuredAt) {
		measuredAt = proof.MeasuredAt.Time
	}
	digest, err := workloadRetirementCoverageDigest(slots)
	if err != nil {
		return nil
	}
	revision := decimal(pair.Revision)
	data, err := json.Marshal(retiredWorkloadData{ComponentID: selector.ComponentID, ComponentKind: selector.ComponentKind,
		RemovedAtRevision: selector.RemovedAtRevision, InstalledFence: &fenceData{Generation: decimal(pair.Generation), Revision: &revision},
		Slots: slots, CoverageDigest: digest})
	if err != nil {
		return nil
	}
	return &wireValue{SnapshotID: selector.SnapshotID, MeasuredAt: timestamp{measuredAt},
		ReadAt: timestamp{readAt}, Data: data}
}
