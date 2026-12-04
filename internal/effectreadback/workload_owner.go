// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const workloadReadbackPath = "/v1/readback"

// WorkloadOwnerScope permits only these workloads targets in the exact project.
type WorkloadOwnerScope struct {
	AccountID string   `json:"accountId"`
	ProjectID string   `json:"projectId"`
	TargetIDs []string `json:"targetIds"`
}

// WorkloadOwnerConfig binds a readback caller and targets to one installation.
type WorkloadOwnerConfig struct {
	InstallationID string
	CallerURI      string
	Scopes         []WorkloadOwnerScope
	Timeout        time.Duration
}

// WorkloadSnapshotReader returns one result per selector from the same
// authorized read. A zero snapshot means the selector lacks a unique result.
type WorkloadSnapshotReader interface {
	FindWorkloadSnapshots(ctx context.Context, queries []WorkloadSnapshotQuery, maxDataBytes int) ([]WorkloadSnapshot, error)
}

// ErrWorkloadSnapshotBatchTooLarge lets the caller split a read without
// receiving partial results from an oversized packet.
var ErrWorkloadSnapshotBatchTooLarge = errors.New("workload snapshot batch exceeds the data budget")

type workloadOwner struct {
	access  *workloadAccess
	timeout time.Duration
	reader  WorkloadSnapshotReader
}

// NewWorkloadOwner serves historical instances readback. The HTTPS listener
// must verify the client certificate against the installed client CA.
func NewWorkloadOwner(config WorkloadOwnerConfig, reader WorkloadSnapshotReader) (http.Handler, error) {
	if config.Timeout == 0 {
		config.Timeout = 2 * time.Second
	}
	if reader == nil {
		return nil, errOwnerConfig
	}
	access, err := compileWorkloadAccess(config)
	if err != nil {
		return nil, err
	}
	return &workloadOwner{access: access, timeout: config.Timeout, reader: reader}, nil
}

// The incoming selector remains raw until it can be decoded against its exact
// kind. The outbound client envelope holds typed selector values instead.
type workloadReadRequest struct {
	Version   int                `json:"version"`
	RequestID string             `json:"requestId"`
	Scope     wireScope          `json:"scope"`
	Items     []workloadReadItem `json:"items"`
}

type workloadReadItem struct {
	ItemID   string            `json:"itemId"`
	Target   store.FenceTarget `json:"target"`
	Kind     string            `json:"kind"`
	Selector json.RawMessage   `json:"selector"`
}

func (o *workloadOwner) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.EscapedPath() != workloadReadbackPath || r.URL.ForceQuery || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !o.access.authenticated(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !workloadJSONRequest(r) {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), o.timeout)
	defer cancel()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxOwnerBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid readback request", http.StatusBadRequest)
		return
	}
	request, queries, err := decodeWorkloadReadRequest(body)
	if err != nil {
		http.Error(w, "invalid readback request", http.StatusBadRequest)
		return
	}
	for _, item := range request.Items {
		if !o.access.allows(request.Scope, item.Target.TargetID) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
	}
	payload, err := o.read(ctx, request, queries)
	if errors.Is(err, errOwnerResponseLimit) {
		http.Error(w, "readback response too large", http.StatusRequestEntityTooLarge)
		return
	}
	if err != nil || ctx.Err() != nil {
		http.Error(w, "readback authority unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(payload)
}

func decodeWorkloadReadRequest(body []byte) (workloadReadRequest, []WorkloadSnapshotQuery, error) {
	var request workloadReadRequest
	if decodeObject(body, &request) != nil || request.Version != 1 || !wireIDPattern.MatchString(request.RequestID) ||
		len(request.Items) == 0 || len(request.Items) > maxBatchItems {
		return workloadReadRequest{}, nil, errMalformedEvidence
	}
	wire := request.Scope
	scope := statusevidence.Scope{
		Address: store.Address{AccountID: wire.Address.AccountID, ProjectID: wire.Address.ProjectID,
			ApplicationID: wire.Address.ApplicationID, EnvironmentID: wire.Address.EnvironmentID},
		AssignmentGeneration: int64(wire.AssignmentGeneration), SpecRevision: int64(wire.SpecRevision),
		ProtectedTargetsDigest: wire.ProtectedTargetsDigest,
	}
	ids := make(map[string]struct{}, len(request.Items))
	queries := make([]WorkloadSnapshotQuery, 0, len(request.Items))
	for _, item := range request.Items {
		_, duplicate := ids[item.ItemID]
		if duplicate || !wireIDPattern.MatchString(item.ItemID) || item.Kind != statusevidence.KindInstances || item.Target.Kind != targetClass(item.Kind) {
			return workloadReadRequest{}, nil, errMalformedEvidence
		}
		var selector instanceSelector
		if decodeObject(item.Selector, &selector) != nil || selector.ObservedAt.IsZero() {
			return workloadReadRequest{}, nil, errMalformedEvidence
		}
		selection, err := CanonicalWorkloadSelection(WorkloadSelection{
			InstallationID: wire.InstallationID, Scope: scope, TargetID: item.Target.TargetID,
			ComponentID: selector.ComponentID, InstanceIDs: selector.InstanceIDs,
		})
		if err != nil {
			return workloadReadRequest{}, nil, err
		}
		queries = append(queries, WorkloadSnapshotQuery{WorkloadSelection: selection, ObservedAt: selector.ObservedAt.Time})
		ids[item.ItemID] = struct{}{}
	}
	return request, queries, nil
}

func (o *workloadOwner) read(ctx context.Context, request workloadReadRequest, queries []WorkloadSnapshotQuery) ([]byte, error) {
	lookups := slices.Clone(queries)
	for i := range lookups {
		lookups[i].InstanceIDs = slices.Clone(lookups[i].InstanceIDs)
	}
	snapshots, err := o.reader.FindWorkloadSnapshots(ctx, lookups, maxOwnerBodyBytes)
	switch {
	case errors.Is(err, ErrWorkloadSnapshotBatchTooLarge):
		return nil, errOwnerResponseLimit
	case err != nil:
		snapshots = make([]WorkloadSnapshot, len(queries))
	case len(snapshots) != len(queries):
		return nil, errMalformedEvidence
	}
	readAt := time.Now().UTC()
	response := wireResponse{Version: request.Version, RequestID: request.RequestID, Scope: request.Scope,
		Results: make([]wireResult, 0, len(request.Items))}
	empty, err := json.Marshal(response)
	if err != nil {
		return nil, err
	}
	responseSize := len(empty)
	for i, item := range request.Items {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		result := wireResult{ItemID: item.ItemID, Target: item.Target, Kind: item.Kind, Result: statusevidence.Unavailable}
		if value := snapshotValue(snapshots[i], queries[i], readAt); value != nil {
			result.Result, result.Value = statusevidence.Confirmed, value
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			return nil, err
		}
		responseSize += len(encoded)
		if i > 0 {
			responseSize++ // The separator between successive result rows.
		}
		if responseSize > maxOwnerBodyBytes {
			return nil, errOwnerResponseLimit
		}
		response.Results = append(response.Results, result)
	}
	return json.Marshal(response)
}

func snapshotValue(snapshot WorkloadSnapshot, query WorkloadSnapshotQuery, readAt time.Time) *wireValue {
	if !wireIDPattern.MatchString(snapshot.SnapshotID) || snapshot.InstallationID != query.InstallationID || snapshot.Scope != query.Scope ||
		snapshot.TargetID != query.TargetID || snapshot.ComponentID != query.ComponentID ||
		!slices.Equal(snapshot.InstanceIDs, query.InstanceIDs) || !validSnapshotTime(snapshot.MeasuredAt) ||
		!validSnapshotTime(snapshot.ValidFrom) || !validSnapshotTime(snapshot.ValidThrough) ||
		query.ObservedAt.Before(snapshot.ValidFrom) || query.ObservedAt.After(snapshot.ValidThrough) || len(snapshot.Data) > maxOwnerBodyBytes {
		return nil
	}
	value := &wireValue{SnapshotID: snapshot.SnapshotID, MeasuredAt: timestamp{snapshot.MeasuredAt}, ReadAt: timestamp{readAt},
		ValidFrom: &timestamp{snapshot.ValidFrom}, ValidThrough: &timestamp{snapshot.ValidThrough}, Data: slices.Clone(snapshot.Data)}
	item := statusevidence.ReadItem{Kind: statusevidence.KindInstances, ComponentID: query.ComponentID, InstanceIDs: query.InstanceIDs}
	if decodeValue(value, item, new(statusevidence.ReadEvidence)) != nil {
		return nil
	}
	return value
}
