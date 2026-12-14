// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const workloadSnapshotPublishPath = "/v1/workload-snapshots"

// WorkloadSnapshotWriter accepts snapshots from the independent observation
// source. The writer must enforce immutable and durable insertion.
type WorkloadSnapshotWriter interface {
	PutWorkloadSnapshot(context.Context, WorkloadSnapshot) error
}

type publishedWorkloadSnapshot struct {
	Version      int               `json:"version"`
	Scope        wireScope         `json:"scope"`
	Target       store.FenceTarget `json:"target"`
	ComponentID  string            `json:"componentId"`
	InstanceIDs  []string          `json:"instanceIds"`
	SnapshotID   string            `json:"snapshotId"`
	MeasuredAt   timestamp         `json:"measuredAt"`
	ValidFrom    timestamp         `json:"validFrom"`
	ValidThrough timestamp         `json:"validThrough"`
	Data         json.RawMessage   `json:"data"`
}

// NewWorkloadSnapshotPublisher builds the observation ingress for the trusted
// workload sampler. Serve it on a listener with a dedicated client CA and peer
// identity, distinct from the controller and Iori's read-back credential.
func NewWorkloadSnapshotPublisher(config WorkloadOwnerConfig, writer WorkloadSnapshotWriter) (http.Handler, error) {
	access, err := compileWorkloadAccess(config)
	if err != nil || writer == nil {
		return nil, errOwnerConfig
	}
	return &workloadPublisher{access: access, timeout: config.Timeout, writer: writer}, nil
}

type workloadPublisher struct {
	access  *workloadAccess
	timeout time.Duration
	writer  WorkloadSnapshotWriter
}

func (server *workloadPublisher) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	if request.URL.EscapedPath() != workloadSnapshotPublishPath || request.URL.ForceQuery || request.URL.RawQuery != "" {
		http.NotFound(response, request)
		return
	}
	if request.Method != http.MethodPost {
		response.Header().Set("Allow", http.MethodPost)
		http.Error(response, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !server.access.authenticated(request) {
		http.Error(response, "forbidden", http.StatusForbidden)
		return
	}
	if !workloadJSONRequest(request) {
		http.Error(response, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	ctx, cancel := context.WithTimeout(request.Context(), server.timeout)
	defer cancel()
	body, err := io.ReadAll(http.MaxBytesReader(response, request.Body, maxOwnerBodyBytes))
	if err != nil {
		var oversized *http.MaxBytesError
		if errors.As(err, &oversized) {
			http.Error(response, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(response, "invalid workload snapshot", http.StatusBadRequest)
		return
	}
	var input publishedWorkloadSnapshot
	if err := decodeObject(body, &input); err != nil || input.Version != 1 || input.Target.Kind != "workloads" {
		http.Error(response, "invalid workload snapshot", http.StatusBadRequest)
		return
	}
	if !server.access.allows(input.Scope, input.Target.TargetID) {
		http.Error(response, "forbidden", http.StatusForbidden)
		return
	}
	address := input.Scope.Address
	snapshot, err := CanonicalWorkloadSnapshot(WorkloadSnapshot{
		WorkloadSelection: WorkloadSelection{
			InstallationID: input.Scope.InstallationID,
			Scope: statusevidence.Scope{
				Address:              store.Address{AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID},
				AssignmentGeneration: int64(input.Scope.AssignmentGeneration), SpecRevision: int64(input.Scope.SpecRevision),
				ProtectedTargetsDigest: input.Scope.ProtectedTargetsDigest,
			},
			TargetID: input.Target.TargetID, ComponentID: input.ComponentID, InstanceIDs: input.InstanceIDs,
		},
		SnapshotID: input.SnapshotID, MeasuredAt: input.MeasuredAt.Time, ValidFrom: input.ValidFrom.Time,
		ValidThrough: input.ValidThrough.Time, Data: input.Data,
	})
	if err != nil || snapshot.MeasuredAt.After(time.Now().Add(5*time.Second)) {
		http.Error(response, "invalid workload snapshot", http.StatusBadRequest)
		return
	}
	if ctx.Err() != nil || server.writer.PutWorkloadSnapshot(ctx, snapshot) != nil || ctx.Err() != nil {
		http.Error(response, "workload snapshot store unavailable", http.StatusServiceUnavailable)
		return
	}
	response.WriteHeader(http.StatusNoContent)
}
