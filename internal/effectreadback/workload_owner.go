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

	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"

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
	Profiles       map[string]WorkloadProfileReader // Keyed by installed workload target ID.
}

// WorkloadSnapshotResult distinguishes a point outside the owner's
// confirmed retention window from a miss within that window. Only a
// confirmed cutoff can retire an unresolved report in the controller.
type WorkloadSnapshotResult struct {
	WorkloadSnapshot
	Expired bool
}

// WorkloadSnapshotReader returns one result per selector from the same
// authorized read. A zero result is inconclusive, including on conflicts.
type WorkloadSnapshotReader interface {
	FindWorkloadSnapshots(ctx context.Context, queries []WorkloadSnapshotQuery, maxDataBytes int) ([]WorkloadSnapshotResult, error)
}

// ErrWorkloadSnapshotBatchTooLarge lets the caller split a read without
// receiving partial results from an oversized packet.
var ErrWorkloadSnapshotBatchTooLarge = errors.New("workload snapshot batch exceeds the data budget")

type workloadOwner struct {
	access       *workloadAccess
	timeout      time.Duration
	reader       WorkloadSnapshotReader
	profiles     map[string]WorkloadProfileReader
	profileLimit *semaphore.Weighted
	suspension   WorkloadSuspensionReader
}

const parallelProfileReads = 8

// NewWorkloadOwner serves historical instances and approved profile metadata. The listener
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
	owner, err := newWorkloadOwner(access, config.Timeout, reader, config.Profiles)
	if err != nil {
		return nil, err
	}
	return owner, nil
}

// NewInstallationWorkloadOwner serves the installed workloads target to its
// API and controller readback identities. The installation address policy is
// checked before any storage or profile lookup.
func NewInstallationWorkloadOwner(installation, targetID string, callerURIs []string, timeout time.Duration,
	allowsAddress func(store.Address) bool, reader WorkloadSnapshotReader, profile WorkloadProfileReader,
	suspension ...WorkloadSuspensionReader,
) (http.Handler, error) {
	if !wireIDPattern.MatchString(installation) || !referencePattern.MatchString(targetID) ||
		timeout <= 0 || timeout > 3*time.Second || len(callerURIs) == 0 || len(callerURIs) > 4 ||
		allowsAddress == nil || reader == nil || len(suspension) > 1 {
		return nil, errOwnerConfig
	}
	for i, uri := range callerURIs {
		if !validOwnerPeerURI(uri) || slices.Contains(callerURIs[:i], uri) {
			return nil, errOwnerConfig
		}
	}
	access := &workloadAccess{installation: installation, installationReaders: slices.Clone(callerURIs),
		targetID: targetID, allowsAddress: allowsAddress}
	profiles := make(map[string]WorkloadProfileReader, 1)
	if profile != nil {
		profiles[targetID] = profile
	}
	owner, err := newWorkloadOwner(access, timeout, reader, profiles)
	if err != nil {
		return nil, err
	}
	if len(suspension) == 1 {
		owner.suspension = suspension[0]
	}
	return owner, nil
}

func newWorkloadOwner(access *workloadAccess, timeout time.Duration, reader WorkloadSnapshotReader,
	config map[string]WorkloadProfileReader,
) (*workloadOwner, error) {
	profiles := make(map[string]WorkloadProfileReader, len(config))
	for target, profile := range config {
		if !referencePattern.MatchString(target) || profile == nil {
			return nil, errOwnerConfig
		}
		profiles[target] = profile
	}
	return &workloadOwner{access: access, timeout: timeout, reader: reader, profiles: profiles,
		profileLimit: semaphore.NewWeighted(parallelProfileReads)}, nil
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

type workloadReadSelections struct {
	instances  []WorkloadSnapshotQuery
	profiles   []WorkloadProfileQuery
	suspension *WorkloadSuspensionQuery
}

func decodeWorkloadReadRequest(body []byte) (workloadReadRequest, workloadReadSelections, error) {
	var request workloadReadRequest
	var queries workloadReadSelections
	if decodeObject(body, &request) != nil || request.Version != 1 || !wireIDPattern.MatchString(request.RequestID) ||
		len(request.Items) == 0 || len(request.Items) > maxBatchItems {
		return workloadReadRequest{}, queries, errMalformedEvidence
	}
	wire := request.Scope
	scope := statusevidence.Scope{
		Address: store.Address{AccountID: wire.Address.AccountID, ProjectID: wire.Address.ProjectID,
			ApplicationID: wire.Address.ApplicationID, EnvironmentID: wire.Address.EnvironmentID},
		AssignmentGeneration: int64(wire.AssignmentGeneration), SpecRevision: int64(wire.SpecRevision),
		ProtectedTargetsDigest: wire.ProtectedTargetsDigest,
	}
	ids := make(map[string]struct{}, len(request.Items))
	if _, err := newWireScope(wire.InstallationID, scope); err != nil || !wireIDPattern.MatchString(wire.InstallationID) {
		return workloadReadRequest{}, queries, errMalformedEvidence
	}
	for _, item := range request.Items {
		_, duplicate := ids[item.ItemID]
		if duplicate || !wireIDPattern.MatchString(item.ItemID) || item.Target.Kind != "workloads" || !referencePattern.MatchString(item.Target.TargetID) {
			return workloadReadRequest{}, queries, errMalformedEvidence
		}
		switch item.Kind {
		case statusevidence.KindInstances:
			var selector instanceSelector
			if decodeObject(item.Selector, &selector) != nil || selector.ObservedAt.IsZero() {
				return workloadReadRequest{}, queries, errMalformedEvidence
			}
			selection, err := CanonicalWorkloadSelection(WorkloadSelection{
				InstallationID: wire.InstallationID, Scope: scope, TargetID: item.Target.TargetID,
				ComponentID: selector.ComponentID, InstanceIDs: selector.InstanceIDs,
			})
			if err != nil {
				return workloadReadRequest{}, queries, err
			}
			queries.instances = append(queries.instances, WorkloadSnapshotQuery{WorkloadSelection: selection, ObservedAt: selector.ObservedAt.Time})
		case workloadProfileKind:
			var selector workloadProfileSelector
			if decodeObject(item.Selector, &selector) != nil || !componentIDPattern.MatchString(selector.ComponentID) ||
				!wireIDPattern.MatchString(selector.ProfileID) {
				return workloadReadRequest{}, queries, errMalformedEvidence
			}
			queries.profiles = append(queries.profiles, WorkloadProfileQuery{InstallationID: wire.InstallationID, Scope: scope,
				Target: item.Target, ComponentID: selector.ComponentID, ProfileID: selector.ProfileID})
		case workloadSuspensionKind:
			var selector workloadSuspensionSelector
			if len(request.Items) != 1 || decodeObject(item.Selector, &selector) != nil || !componentIDPattern.MatchString(selector.ComponentID) {
				return workloadReadRequest{}, queries, errMalformedEvidence
			}
			queries.suspension = &WorkloadSuspensionQuery{InstallationID: wire.InstallationID, Scope: scope,
				Target: item.Target, ComponentID: selector.ComponentID}
		default:
			return workloadReadRequest{}, queries, errMalformedEvidence
		}
		ids[item.ItemID] = struct{}{}
	}
	return request, queries, nil
}

func (o *workloadOwner) readSnapshots(ctx context.Context, queries []WorkloadSnapshotQuery) ([]WorkloadSnapshotResult, error) {
	if len(queries) == 0 {
		return nil, nil
	}
	lookups := slices.Clone(queries)
	for i := range lookups {
		lookups[i].InstanceIDs = slices.Clone(lookups[i].InstanceIDs)
	}
	snapshots, err := o.reader.FindWorkloadSnapshots(ctx, lookups, maxOwnerBodyBytes)
	switch {
	case errors.Is(err, ErrWorkloadSnapshotBatchTooLarge):
		return nil, errOwnerResponseLimit
	case err != nil:
		snapshots = make([]WorkloadSnapshotResult, len(queries))
	case len(snapshots) != len(queries):
		return nil, errMalformedEvidence
	}
	return snapshots, nil
}

func (o *workloadOwner) read(ctx context.Context, request workloadReadRequest, queries workloadReadSelections) ([]byte, error) {
	snapshots, err := o.readSnapshots(ctx, queries.instances)
	if err != nil {
		return nil, err
	}
	readAt := time.Now().UTC()
	profiles := o.readProfiles(ctx, queries.profiles)
	response := wireResponse{Version: request.Version, RequestID: request.RequestID, Scope: request.Scope,
		Results: make([]wireResult, 0, len(request.Items))}
	empty, err := json.Marshal(response)
	if err != nil {
		return nil, err
	}
	responseSize := len(empty)
	var instanceIndex, profileIndex int
	for i, item := range request.Items {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		result := wireResult{ItemID: item.ItemID, Target: item.Target, Kind: item.Kind, Result: statusevidence.Unavailable}
		switch item.Kind {
		case statusevidence.KindInstances:
			row := snapshots[instanceIndex]
			if row.Expired {
				if row.SnapshotID != "" || len(row.Data) != 0 {
					return nil, errMalformedEvidence
				}
				result.Result = statusevidence.MissingOrMismatch
			} else if value := snapshotValue(row.WorkloadSnapshot, queries.instances[instanceIndex], readAt); value != nil {
				result.Result, result.Value = statusevidence.Confirmed, value
			}
			instanceIndex++
		case workloadProfileKind:
			if fact, known := profiles[queries.profiles[profileIndex]]; known {
				result.Result, result.Value = fact.result, fact.value
			}
			profileIndex++
		case workloadSuspensionKind:
			if value := o.readSuspension(ctx, *queries.suspension); value != nil {
				result.Result, result.Value = statusevidence.Confirmed, value
			}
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

type workloadProfileFact struct {
	result string
	value  *wireValue
}

func (o *workloadOwner) readProfiles(ctx context.Context, queries []WorkloadProfileQuery) map[WorkloadProfileQuery]workloadProfileFact {
	indices := make(map[WorkloadProfileQuery]int, len(queries))
	facts := make([]workloadProfileFact, len(queries))
	var group errgroup.Group
	group.SetLimit(parallelProfileReads)
	for i, query := range queries {
		reader := o.profiles[query.Target.TargetID]
		if _, repeated := indices[query]; repeated || reader == nil {
			continue
		}
		indices[query] = i
		group.Go(func() error {
			facts[i] = workloadProfileFact{result: statusevidence.Unavailable}
			if o.profileLimit.Acquire(ctx, 1) != nil {
				return nil
			}
			defer o.profileLimit.Release(1)
			plan, err := reader.ReadWorkloadProfile(ctx, query)
			if err != nil || ctx.Err() != nil {
				return nil
			}
			if plan == nil {
				facts[i] = workloadProfileFact{result: statusevidence.MissingOrMismatch}
			} else if value := profileOwnerValue(plan, query, time.Now().UTC()); value != nil {
				facts[i] = workloadProfileFact{result: statusevidence.Confirmed, value: value}
			}
			return nil
		})
	}
	_ = group.Wait()
	result := make(map[WorkloadProfileQuery]workloadProfileFact, len(indices))
	for query, i := range indices {
		result[query] = facts[i]
	}
	return result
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
