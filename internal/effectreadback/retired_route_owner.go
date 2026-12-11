// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

// RetiredRouteOwnerConfig grants exact readback to Iori and optionally grants
// snapshot collection to the configured controller for one route binding.
type RetiredRouteOwnerConfig struct {
	Scope         routeledger.Scope
	ReaderURI     string
	ControllerURI string
	ControllerID  string
	Timeout       time.Duration
}

// RetiredRouteSnapshotReader captures and reads immutable route snapshots.
// A batch read returns one entry per lookup in the same order.
type RetiredRouteSnapshotReader interface {
	CaptureRetired(context.Context, routeledger.RetiredQuery, string, string) (routeledger.RetiredSnapshot, error)
	ReadRetired(context.Context, []routeledger.RetiredLookup) ([]*routeledger.RetiredSnapshot, error)
}

type retiredRouteOwner struct {
	scope         routeledger.Scope
	controllerURI string
	controllerID  string
	journal       RetiredRouteSnapshotReader
}

// NewRetiredRouteOwner serves route retirement evidence at the readback path.
// Its listener must require and verify client certificates.
func NewRetiredRouteOwner(cfg RetiredRouteOwnerConfig, journal RetiredRouteSnapshotReader) (http.Handler, error) {
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}
	if journal == nil || !cfg.Scope.Valid() || (cfg.ControllerURI == "") != (cfg.ControllerID == "") ||
		(cfg.ControllerURI != "" && (cfg.ControllerURI == cfg.ReaderURI || !referencePattern.MatchString(cfg.ControllerID))) {
		return nil, errOwnerConfig
	}
	scope := cfg.Scope
	access := WorkloadOwnerConfig{
		InstallationID: scope.InstallationID, Timeout: cfg.Timeout,
		Scopes: []WorkloadOwnerScope{{AccountID: scope.Address.AccountID, ProjectID: scope.Address.ProjectID, TargetIDs: []string{scope.TargetID}}},
	}
	peers := make(map[string]*workloadAccess, 2)
	uris := []string{cfg.ReaderURI}
	if cfg.ControllerURI != "" {
		uris = append(uris, cfg.ControllerURI)
	}
	for _, uri := range uris {
		access.CallerURI = uri
		allowed, err := compileWorkloadAccess(access)
		if err != nil {
			return nil, err
		}
		peers[uri] = allowed
	}
	owner := retiredRouteOwner{scope: scope, controllerURI: cfg.ControllerURI, controllerID: cfg.ControllerID, journal: journal}
	return workloadAuthorityHandler(workloadReadbackPath, cfg.Timeout, peers, owner.read), nil
}

func (o retiredRouteOwner) read(ctx context.Context, w http.ResponseWriter, access *workloadAccess, body []byte) {
	collect := access.callerURI == o.controllerURI
	var packet workloadReadRequest
	if decodeObject(body, &packet) != nil || packet.Version != 1 || !wireIDPattern.MatchString(packet.RequestID) ||
		len(packet.Items) == 0 || len(packet.Items) > maxBatchItems || (collect && len(packet.Items) != 1) {
		http.Error(w, "invalid retired route readback request", http.StatusBadRequest)
		return
	}
	scope := packet.Scope
	query := routeledger.RetiredQuery{Scope: o.scope, Generation: int64(scope.AssignmentGeneration),
		Revision: int64(scope.SpecRevision), TargetsDigest: scope.ProtectedTargetsDigest}
	expected, err := newWireScope(o.scope.InstallationID, statusevidence.Scope{
		Address: o.scope.Address, AssignmentGeneration: query.Generation, SpecRevision: query.Revision,
		ProtectedTargetsDigest: query.TargetsDigest,
	})
	if err != nil {
		http.Error(w, "invalid retired route readback scope", http.StatusBadRequest)
		return
	}
	if scope != expected || !access.allows(scope, o.scope.TargetID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	target := store.FenceTarget{Kind: "routes", TargetID: o.scope.TargetID}
	lookups := make([]routeledger.RetiredLookup, len(packet.Items))
	ids := make(map[string]bool, len(lookups))
	for i, item := range packet.Items {
		if item.Target != target {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		selector, ok := retiredOwnerSelector(item, query.Revision, collect)
		if !ok || ids[item.ItemID] {
			http.Error(w, "invalid retired route readback selector", http.StatusBadRequest)
			return
		}
		if selector.Ref != (selectorRef{ID: o.scope.RouteID, Version: o.scope.RouteVersion}) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		ids[item.ItemID] = true
		query.RemovedAtRevision = int64(selector.RemovedAtRevision)
		lookups[i] = routeledger.RetiredLookup{Query: query, SnapshotID: selector.SnapshotID}
	}

	snapshots, err := o.snapshots(ctx, packet.RequestID, packet.Items[0].ItemID, lookups, collect)
	if err != nil || len(snapshots) != len(lookups) || ctx.Err() != nil {
		retiredRouteUnavailable(w)
		return
	}
	response := wireResponse{Version: packet.Version, RequestID: packet.RequestID, Scope: scope,
		Results: make([]wireResult, len(lookups))}
	readAt := time.Now().UTC()
	for i, item := range packet.Items {
		row := wireResult{ItemID: item.ItemID, Target: item.Target, Kind: item.Kind, Result: statusevidence.Unavailable}
		if snapshots[i] == nil && !collect {
			row.Result = statusevidence.MissingOrMismatch
		}
		if value := retiredRouteValue(lookups[i], snapshots[i], readAt); value != nil {
			row.Result, row.Value = statusevidence.Confirmed, value
		}
		response.Results[i] = row
	}
	payload, err := json.Marshal(response)
	if err != nil || ctx.Err() != nil {
		retiredRouteUnavailable(w)
		return
	}
	if len(payload) > maxOwnerBodyBytes {
		http.Error(w, "readback response too large", http.StatusRequestEntityTooLarge)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(payload)
}

func retiredOwnerSelector(item workloadReadItem, revision int64, collect bool) (routeSelector, bool) {
	var selector routeSelector
	if item.Kind != statusevidence.KindRetiredRoute || !wireIDPattern.MatchString(item.ItemID) ||
		decodeObject(item.Selector, &selector) != nil || !referencePattern.MatchString(selector.Ref.ID) ||
		!referencePattern.MatchString(selector.Ref.Version) || selector.RemovedAtRevision < 2 ||
		int64(selector.RemovedAtRevision) > revision {
		return routeSelector{}, false
	}
	// An omitted snapshot ID selects collection. An explicit empty ID does
	// not select either operation, and retired routes have no component.
	var fields struct {
		ComponentID *string `json:"componentId"`
		SnapshotID  *string `json:"destinationSnapshotId"`
	}
	if json.Unmarshal(item.Selector, &fields) != nil || fields.ComponentID != nil ||
		(collect && fields.SnapshotID != nil) || (!collect && !wireIDPattern.MatchString(selector.SnapshotID)) {
		return routeSelector{}, false
	}
	return selector, true
}

func (o retiredRouteOwner) snapshots(ctx context.Context, requestID, itemID string,
	lookups []routeledger.RetiredLookup, collect bool) ([]*routeledger.RetiredSnapshot, error) {
	if !collect {
		return o.journal.ReadRetired(ctx, lookups)
	}
	binding, err := json.Marshal(struct {
		Scope        routeledger.Scope
		ControllerID string
		RequestID    string
		ItemID       string
	}{o.scope, o.controllerID, requestID, itemID})
	if err != nil {
		return nil, err
	}
	digest, err := jcsDigest(binding)
	if err != nil {
		return nil, err
	}
	lookups[0].SnapshotID = "rs-" + strings.TrimPrefix(digest, "sha256:")
	snapshot, err := o.journal.CaptureRetired(ctx, lookups[0].Query, lookups[0].SnapshotID, o.controllerID)
	if errors.Is(err, routeledger.ErrStale) || errors.Is(err, routeledger.ErrConflict) {
		return []*routeledger.RetiredSnapshot{nil}, nil
	}
	if err != nil {
		return nil, err
	}
	return []*routeledger.RetiredSnapshot{&snapshot}, nil
}

type retiredRouteDestination struct {
	ID        string      `json:"destinationId"`
	Accepting bool        `json:"accepting"`
	InFlight  int64       `json:"inFlight"`
	Backend   backendData `json:"backend"`
}

func retiredRouteValue(lookup routeledger.RetiredLookup, snapshot *routeledger.RetiredSnapshot, readAt time.Time) *wireValue {
	if snapshot == nil || snapshot.Query != lookup.Query || snapshot.SnapshotID != lookup.SnapshotID ||
		snapshot.EdgeVersion <= 0 || !validSnapshotTime(snapshot.MeasuredAt) || snapshot.MeasuredAt.After(readAt) ||
		snapshot.Destinations == nil || len(snapshot.Destinations) > maxPayloadDestinations {
		return nil
	}
	query := snapshot.Query
	revision := decimal(query.Revision)
	// Retired destinations have backend identity and no workload instance.
	data := struct {
		retiredRouteData
		Destinations []retiredRouteDestination `json:"destinations"`
	}{
		retiredRouteData: retiredRouteData{
			Ref:               routeReference{ID: query.Scope.RouteID, Version: query.Scope.RouteVersion},
			RemovedAtRevision: decimal(query.RemovedAtRevision), EdgeConfigVersion: "edge-" + strconv.FormatInt(snapshot.EdgeVersion, 10),
			InstalledFence: &fenceData{Generation: decimal(query.Generation), Revision: &revision},
		},
		Destinations: make([]retiredRouteDestination, 0, len(snapshot.Destinations)),
	}
	for _, destination := range snapshot.Destinations {
		backend := destination.Backend
		id := sha256.Sum256([]byte(backend.ClusterID + "\x00" + backend.NamespaceUID + "\x00" + backend.PodUID))
		data.Destinations = append(data.Destinations, retiredRouteDestination{
			ID: "rd-" + hex.EncodeToString(id[:]), Accepting: destination.Accepting, InFlight: destination.InFlight,
			Backend: backendData{ClusterID: backend.ClusterID, NamespaceUID: backend.NamespaceUID, PodUID: backend.PodUID},
		})
	}
	raw, err := json.Marshal(data)
	item := statusevidence.ReadItem{RouteID: query.Scope.RouteID, RouteVersion: query.Scope.RouteVersion,
		RemovedAtRevision: query.RemovedAtRevision}
	if err != nil || decodeRetiredRoute(raw, item, &statusevidence.ReadEvidence{}) != nil {
		return nil
	}
	return &wireValue{SnapshotID: snapshot.SnapshotID, MeasuredAt: timestamp{snapshot.MeasuredAt},
		ReadAt: timestamp{readAt}, Data: raw}
}

func retiredRouteUnavailable(w http.ResponseWriter) {
	http.Error(w, "retired route authority unavailable", http.StatusServiceUnavailable)
}
