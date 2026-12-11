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

// ActiveRouteOwnerConfig pins one active route, its workload component, and its
// HTTPS endpoint. Only the optional controller peer can capture a snapshot.
type ActiveRouteOwnerConfig struct {
	Scope         routeledger.Scope
	ComponentID   string
	Endpoint      string
	ReaderURI     string
	ControllerURI string
	ControllerID  string
	Timeout       time.Duration
}

// ActiveRouteSnapshotReader captures an immutable snapshot with a verified
// HTTPS probe and reads saved snapshots in lookup order.
type ActiveRouteSnapshotReader interface {
	CaptureActive(context.Context, routeledger.ActiveQuery, string, string) (routeledger.ActiveSnapshot, error)
	ReadActive(context.Context, []routeledger.ActiveLookup) ([]*routeledger.ActiveSnapshot, error)
}

type activeRouteOwner struct {
	config  ActiveRouteOwnerConfig
	journal ActiveRouteSnapshotReader
}

// NewActiveRouteOwner serves active route evidence at the readback path. Its
// listener must require and verify client certificates.
func NewActiveRouteOwner(cfg ActiveRouteOwnerConfig, journal ActiveRouteSnapshotReader) (http.Handler, error) {
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}
	maxTimeout := 3 * time.Second
	if cfg.ControllerURI != "" {
		maxTimeout = 10 * time.Second
	}
	if journal == nil || !cfg.Scope.Valid() || !componentIDPattern.MatchString(cfg.ComponentID) ||
		cfg.Timeout < 0 || cfg.Timeout > maxTimeout ||
		!validReadbackEndpoint(cfg.Endpoint) || (cfg.ControllerURI == "") != (cfg.ControllerID == "") ||
		(cfg.ControllerURI != "" && (cfg.ControllerURI == cfg.ReaderURI || !referencePattern.MatchString(cfg.ControllerID))) {
		return nil, errOwnerConfig
	}
	scope := cfg.Scope
	access := WorkloadOwnerConfig{
		InstallationID: scope.InstallationID, Timeout: min(3*time.Second, cfg.Timeout),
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
	owner := activeRouteOwner{config: cfg, journal: journal}
	return workloadAuthorityHandler(workloadReadbackPath, cfg.Timeout, peers, owner.read), nil
}

func (o activeRouteOwner) read(ctx context.Context, w http.ResponseWriter, access *workloadAccess, body []byte) {
	collect := access.callerURI == o.config.ControllerURI
	var packet workloadReadRequest
	if decodeObject(body, &packet) != nil || packet.Version != 1 || !wireIDPattern.MatchString(packet.RequestID) ||
		len(packet.Items) == 0 || len(packet.Items) > maxBatchItems || (collect && len(packet.Items) != 1) {
		http.Error(w, "invalid active route readback request", http.StatusBadRequest)
		return
	}
	scope := packet.Scope
	query := routeledger.ActiveQuery{Scope: o.config.Scope, Generation: int64(scope.AssignmentGeneration),
		Revision: int64(scope.SpecRevision), TargetsDigest: scope.ProtectedTargetsDigest, ComponentID: o.config.ComponentID}
	expected, err := newWireScope(query.Scope.InstallationID, statusevidence.Scope{
		Address: query.Scope.Address, AssignmentGeneration: query.Generation, SpecRevision: query.Revision,
		ProtectedTargetsDigest: query.TargetsDigest,
	})
	if err != nil {
		http.Error(w, "invalid active route readback scope", http.StatusBadRequest)
		return
	}
	target := store.FenceTarget{Kind: "routes", TargetID: query.Scope.TargetID}
	if scope != expected || !access.allows(scope, target.TargetID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	lookups := make([]routeledger.ActiveLookup, len(packet.Items))
	ids := make(map[string]struct{}, len(lookups))
	for i, item := range packet.Items {
		if item.Target != target {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		selector, ok := activeOwnerSelector(item, collect)
		if _, duplicate := ids[item.ItemID]; !ok || duplicate {
			http.Error(w, "invalid active route readback selector", http.StatusBadRequest)
			return
		}
		if selector.Ref != (selectorRef{ID: query.Scope.RouteID, Version: query.Scope.RouteVersion}) || selector.ComponentID != query.ComponentID {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		ids[item.ItemID] = struct{}{}
		lookups[i] = routeledger.ActiveLookup{Query: query}
		if selector.SnapshotID != nil {
			lookups[i].SnapshotID = *selector.SnapshotID
		}
	}

	snapshots, err := o.snapshots(ctx, packet.RequestID, packet.Items[0].ItemID, lookups, collect)
	if err != nil || len(snapshots) != len(lookups) || ctx.Err() != nil {
		activeRouteUnavailable(w)
		return
	}
	response := wireResponse{Version: packet.Version, RequestID: packet.RequestID, Scope: scope,
		Results: make([]wireResult, len(lookups))}
	readAt := time.Now().UTC()
	size := 0
	for i, item := range packet.Items {
		if ctx.Err() != nil {
			activeRouteUnavailable(w)
			return
		}
		row := wireResult{ItemID: item.ItemID, Target: item.Target, Kind: item.Kind, Result: statusevidence.Unavailable}
		if snapshots[i] == nil && !collect {
			row.Result = statusevidence.MissingOrMismatch
		}
		if value := activeRouteValue(lookups[i], snapshots[i], o.config.Endpoint, readAt); value != nil {
			row.Result, row.Value = statusevidence.Confirmed, value
			size += len(value.Data)
			if size > maxOwnerBodyBytes {
				http.Error(w, "readback response too large", http.StatusRequestEntityTooLarge)
				return
			}
		}
		response.Results[i] = row
	}
	payload, err := json.Marshal(response)
	if err != nil || ctx.Err() != nil {
		activeRouteUnavailable(w)
		return
	}
	if len(payload) > maxOwnerBodyBytes {
		http.Error(w, "readback response too large", http.StatusRequestEntityTooLarge)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(payload)
}

type activeRouteSelector struct {
	Ref         selectorRef `json:"ref"`
	ComponentID string      `json:"componentId"`
	SnapshotID  *string     `json:"destinationSnapshotId,omitempty"`
}

func activeOwnerSelector(item workloadReadItem, collect bool) (activeRouteSelector, bool) {
	var selector activeRouteSelector
	if item.Kind != statusevidence.KindRoute || !wireIDPattern.MatchString(item.ItemID) ||
		decodeObject(item.Selector, &selector) != nil || !referencePattern.MatchString(selector.Ref.ID) ||
		!referencePattern.MatchString(selector.Ref.Version) || !componentIDPattern.MatchString(selector.ComponentID) {
		return activeRouteSelector{}, false
	}
	if collect {
		return selector, selector.SnapshotID == nil
	}
	return selector, selector.SnapshotID != nil && wireIDPattern.MatchString(*selector.SnapshotID)
}

func (o activeRouteOwner) snapshots(ctx context.Context, requestID, itemID string,
	lookups []routeledger.ActiveLookup, collect bool) ([]*routeledger.ActiveSnapshot, error) {
	if !collect {
		return o.journal.ReadActive(ctx, lookups)
	}
	snapshotID, err := activeCaptureSnapshotID(o.config.Scope, o.config.ControllerID, requestID, itemID)
	if err != nil {
		return nil, err
	}
	lookups[0].SnapshotID = snapshotID
	snapshot, err := o.journal.CaptureActive(ctx, lookups[0].Query, snapshotID, o.config.ControllerID)
	if errors.Is(err, routeledger.ErrStale) || errors.Is(err, routeledger.ErrConflict) {
		return []*routeledger.ActiveSnapshot{nil}, nil
	}
	if err != nil {
		return nil, err
	}
	if snapshot.Probe.Claim.Fence.ControllerID != o.config.ControllerID {
		return []*routeledger.ActiveSnapshot{nil}, nil
	}
	return []*routeledger.ActiveSnapshot{&snapshot}, nil
}

func activeCaptureSnapshotID(scope routeledger.Scope, controllerID, requestID, itemID string) (string, error) {
	binding, err := json.Marshal(struct {
		Scope        routeledger.Scope
		ControllerID string
		RequestID    string
		ItemID       string
	}{scope, controllerID, requestID, itemID})
	if err != nil {
		return "", err
	}
	digest, err := jcsDigest(binding)
	if err != nil {
		return "", err
	}
	return "as-" + strings.TrimPrefix(digest, "sha256:"), nil
}

func activeRouteValue(lookup routeledger.ActiveLookup, snapshot *routeledger.ActiveSnapshot, endpoint string, readAt time.Time) *wireValue {
	if snapshot == nil || snapshot.Query != lookup.Query || snapshot.SnapshotID != lookup.SnapshotID ||
		snapshot.Endpoint != endpoint || snapshot.EdgeVersion <= 0 || !validSnapshotTime(snapshot.MeasuredAt) ||
		!validSnapshotTime(snapshot.ValidFrom) || snapshot.MeasuredAt.After(readAt) ||
		len(snapshot.Destinations) == 0 || len(snapshot.Destinations) > maxPayloadDestinations {
		return nil
	}
	query := snapshot.Query
	claim, outcome := snapshot.Probe.Claim, snapshot.Probe.Outcome
	if claim.Scope != query.Scope || claim.EdgeVersion != snapshot.EdgeVersion ||
		claim.Fence.Generation != query.Generation || claim.Fence.Revision != query.Revision ||
		claim.Fence.TargetsDigest != query.TargetsDigest || !referencePattern.MatchString(claim.Fence.ControllerID) ||
		outcome.Status < http.StatusOK || outcome.Status >= http.StatusMultipleChoices || outcome.StartedAt.Before(snapshot.ValidFrom) {
		return nil
	}
	revision := decimal(query.Revision)
	edgeVersion := "edge-" + strconv.FormatInt(snapshot.EdgeVersion, 10)
	// The trusted collector persists the witness only after an HTTPS request
	// with normal certificate verification agrees with the recorded dispatch.
	tlsVerified := true
	data := routeData{
		Ref: routeReference{ID: query.Scope.RouteID, Version: query.Scope.RouteVersion}, ComponentID: query.ComponentID,
		Endpoint: snapshot.Endpoint, EdgeConfigVersion: edgeVersion,
		InstalledFence: &fenceData{Generation: decimal(query.Generation), Revision: &revision},
		Destinations:   make([]destinationData, 0, len(snapshot.Destinations)),
		Probe: &probeData{ProbeRequestID: claim.RequestID, SnapshotID: snapshot.SnapshotID, EdgeConfigVersion: edgeVersion,
			Backend: activeBackendData(claim.Backend), StartedAt: timestamp{outcome.StartedAt}, CompletedAt: timestamp{outcome.CompletedAt},
			TLSVerified: &tlsVerified, HTTPStatus: int32(outcome.Status)},
	}
	var probeAccepting bool
	instanceIDs := make(map[string]struct{}, len(snapshot.Destinations))
	for _, destination := range snapshot.Destinations {
		instance, backend := destination.Instance, destination.Backend
		if _, duplicate := instanceIDs[backend.PodUID]; duplicate || instance.Backend != backend {
			return nil
		}
		instanceIDs[backend.PodUID] = struct{}{}
		probeAccepting = probeAccepting || (backend == claim.Backend && destination.Accepting)
		id := sha256.Sum256([]byte(backend.ClusterID + "\x00" + backend.NamespaceUID + "\x00" + backend.PodUID))
		wireBackend := activeBackendData(backend)
		data.Destinations = append(data.Destinations, destinationData{
			ID: "ad-" + hex.EncodeToString(id[:]), Accepting: &destination.Accepting, InFlight: &destination.InFlight,
			Backend: &wireBackend, Instance: &destinationInstanceData{
				InstanceID: backend.PodUID, Generation: decimal(instance.Generation), Revision: decimal(instance.Revision),
				ImageDigest: instance.ImageDigest, RuntimeImageDigest: instance.RuntimeImageDigest, AppliedFingerprint: instance.AppliedFingerprint,
			},
		})
	}
	if !probeAccepting {
		return nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return nil
	}
	value := &wireValue{SnapshotID: snapshot.SnapshotID, MeasuredAt: timestamp{snapshot.MeasuredAt}, ReadAt: timestamp{readAt},
		ValidFrom: &timestamp{snapshot.ValidFrom}, ValidThrough: &timestamp{snapshot.MeasuredAt}, Data: raw}
	item := statusevidence.ReadItem{Kind: statusevidence.KindRoute, ComponentID: query.ComponentID,
		RouteID: query.Scope.RouteID, RouteVersion: query.Scope.RouteVersion, SnapshotID: lookup.SnapshotID}
	if decodeValue(value, item, new(statusevidence.ReadEvidence)) != nil {
		return nil
	}
	return value
}

func activeBackendData(backend routeledger.Backend) backendData {
	return backendData{ClusterID: backend.ClusterID, NamespaceUID: backend.NamespaceUID, PodUID: backend.PodUID}
}

func activeRouteUnavailable(w http.ResponseWriter) {
	http.Error(w, "active route authority unavailable", http.StatusServiceUnavailable)
}
