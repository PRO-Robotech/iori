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
	if owner == nil || len(readers) == 0 {
		return nil, errOwnerConfig
	}
	if timeout == 0 {
		timeout = 2 * time.Second
	}
	key := owner.Key()
	peers := make(map[string]*workloadAccess, len(readers))
	scope := wireScope{InstallationID: key.InstallationID,
		Address: wireAddress{AccountID: key.Address.AccountID, ProjectID: key.Address.ProjectID,
			ApplicationID: key.Address.ApplicationID, EnvironmentID: key.Address.EnvironmentID}}
	for _, peer := range readers {
		access, err := compileWorkloadAccess(WorkloadOwnerConfig{InstallationID: key.InstallationID,
			CallerURI: peer.PeerURI, Scopes: peer.Scopes, Timeout: timeout})
		if err != nil || peers[peer.PeerURI] != nil || !access.allows(scope, key.TargetID) {
			return nil, errOwnerConfig
		}
		peers[peer.PeerURI] = access
	}
	return workloadAuthorityHandler(workloadReadbackPath, timeout, peers,
		func(ctx context.Context, w http.ResponseWriter, _ *workloadAccess, body []byte) {
			readWorkloadFence(ctx, w, body, scope, owner)
		}), nil
}

func readWorkloadFence(ctx context.Context, w http.ResponseWriter, body []byte, pinned wireScope, owner *workloadfence.Owner) {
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
	if scope.InstallationID != pinned.InstallationID || scope.Address != pinned.Address {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	report := statusevidence.Scope{Address: owner.Key().Address,
		AssignmentGeneration: int64(scope.AssignmentGeneration), SpecRevision: int64(scope.SpecRevision),
		ProtectedTargetsDigest: scope.ProtectedTargetsDigest}
	if _, err := newWireFenceScope(scope.InstallationID, report); err != nil {
		http.Error(w, "invalid fence request", http.StatusBadRequest)
		return
	}
	response := wireResponse{Version: 1, RequestID: packet.RequestID, Scope: scope,
		Results: make([]wireResult, 0, len(packet.Items))}
	ids := make(map[string]struct{}, len(packet.Items))
	for _, item := range packet.Items {
		if item.Target != (store.FenceTarget{Kind: "workloads", TargetID: owner.Key().TargetID}) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		_, duplicate := ids[item.ItemID]
		var selector struct{}
		if duplicate || !wireIDPattern.MatchString(item.ItemID) || item.Kind != "fence" || decodeObject(item.Selector, &selector) != nil {
			http.Error(w, "invalid fence request", http.StatusBadRequest)
			return
		}
		ids[item.ItemID] = struct{}{}
		response.Results = append(response.Results, wireResult{ItemID: item.ItemID, Target: item.Target, Kind: item.Kind,
			Result: statusevidence.Unavailable})
	}
	observation, err := owner.Observe(ctx, workloadfence.Pair{Generation: report.AssignmentGeneration,
		Revision: report.SpecRevision, TargetsDigest: report.ProtectedTargetsDigest})
	if err == nil {
		revision, unresolved := scope.SpecRevision, 0
		data, err := json.Marshal(profileFenceData{InstalledFence: fenceData{Generation: scope.AssignmentGeneration, Revision: &revision},
			State: string(observation.State), InventoryDigest: observation.InventoryDigest, UnresolvedCount: &unresolved})
		if err != nil {
			planOwnerUnavailable(w)
			return
		}
		value := &wireValue{SnapshotID: observation.SnapshotID, MeasuredAt: timestamp{observation.MeasuredAt},
			ReadAt: timestamp{observation.ReadAt}, Data: data}
		for i := range response.Results {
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
