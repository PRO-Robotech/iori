// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

// JobOwnerConfig binds the Iori reader to one journal scope and target.
type JobOwnerConfig struct {
	Scope     jobledger.Scope
	ReaderURI string
	Timeout   time.Duration
}

type JobOutcomeReader interface {
	ReadOutcomes(context.Context, []jobledger.Key) ([]*jobledger.OutcomeRecord, error)
	ReadGate(context.Context, jobledger.Scope) (*jobledger.Gate, error)
}

// NewJobOwner serves immutable historical outcomes through the current open
// gate. Its listener verifies the Iori client certificate.
func NewJobOwner(cfg JobOwnerConfig, reader JobOutcomeReader) (http.Handler, error) {
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}
	scope := cfg.Scope
	address := scope.Address
	if reader == nil || !referencePattern.MatchString(scope.OwnerID) ||
		!applicationIDPattern.MatchString(address.ApplicationID) || !environmentIDPattern.MatchString(address.EnvironmentID) {
		return nil, errOwnerConfig
	}
	access, err := compileWorkloadAccess(WorkloadOwnerConfig{
		InstallationID: scope.InstallationID, CallerURI: cfg.ReaderURI, Timeout: cfg.Timeout,
		Scopes: []WorkloadOwnerScope{{AccountID: address.AccountID, ProjectID: address.ProjectID, TargetIDs: []string{scope.TargetID}}},
	})
	if err != nil {
		return nil, err
	}
	owner := jobReadOwner{scope: scope, reader: reader}
	return workloadAuthorityHandler(workloadReadbackPath, cfg.Timeout,
		map[string]*workloadAccess{cfg.ReaderURI: access}, owner.read), nil
}

type jobReadOwner struct {
	scope  jobledger.Scope
	reader JobOutcomeReader
}

func (o jobReadOwner) read(ctx context.Context, w http.ResponseWriter, access *workloadAccess, body []byte) {
	var packet workloadReadRequest
	if decodeObject(body, &packet) != nil || packet.Version != 1 || !wireIDPattern.MatchString(packet.RequestID) ||
		len(packet.Items) == 0 || len(packet.Items) > maxBatchItems {
		http.Error(w, "invalid job readback request", http.StatusBadRequest)
		return
	}
	scope := packet.Scope
	address := o.scope.Address
	report := statusevidence.Scope{Address: address, AssignmentGeneration: int64(scope.AssignmentGeneration),
		SpecRevision: int64(scope.SpecRevision), ProtectedTargetsDigest: scope.ProtectedTargetsDigest}
	expected, err := newWireScope(o.scope.InstallationID, report)
	if err != nil {
		http.Error(w, "invalid job readback scope", http.StatusBadRequest)
		return
	}
	if expected != scope || !access.allows(scope, o.scope.TargetID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	ids := make(map[string]struct{}, len(packet.Items))
	selectors := make([]jobSelector, len(packet.Items))
	keys := make([]jobledger.Key, len(packet.Items))
	for i, item := range packet.Items {
		if item.Target != (store.FenceTarget{Kind: "jobs", TargetID: o.scope.TargetID}) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		sel := &selectors[i]
		if _, duplicate := ids[item.ItemID]; duplicate || !wireIDPattern.MatchString(item.ItemID) ||
			item.Kind != statusevidence.KindJob || decodeObject(item.Selector, sel) != nil ||
			!componentIDPattern.MatchString(sel.ComponentID) || !referencePattern.MatchString(sel.RunKey) ||
			!wireDigestPattern.MatchString(sel.RunDefinitionDigest) || !wireIDPattern.MatchString(sel.ExecutionRef) {
			http.Error(w, "invalid job readback selector", http.StatusBadRequest)
			return
		}
		ids[item.ItemID] = struct{}{}
		keys[i] = jobledger.Key{InstallationID: o.scope.InstallationID, Address: address, ComponentID: sel.ComponentID, RunKey: sel.RunKey}
	}
	gate, err := o.reader.ReadGate(ctx, o.scope)
	pair := jobledger.Pair{Generation: report.AssignmentGeneration, Revision: report.SpecRevision, TargetsDigest: report.ProtectedTargetsDigest}
	if err != nil || gate == nil || !gate.Open || gate.Scope != o.scope ||
		gate.Pair.Generation != pair.Generation || gate.Pair.TargetsDigest != pair.TargetsDigest || gate.Pair.Revision < pair.Revision {
		planOwnerUnavailable(w)
		return
	}
	records, err := o.reader.ReadOutcomes(ctx, keys)
	if err != nil || len(records) != len(keys) {
		planOwnerUnavailable(w)
		return
	}
	response := wireResponse{Version: packet.Version, RequestID: packet.RequestID, Scope: scope,
		Results: make([]wireResult, len(packet.Items))}
	for i, item := range packet.Items {
		response.Results[i] = o.readItem(item, selectors[i], pair, keys[i], records[i])
	}
	current, err := o.reader.ReadGate(ctx, o.scope)
	if err != nil || current == nil || *current != *gate || ctx.Err() != nil {
		planOwnerUnavailable(w)
		return
	}
	readAt := time.Now().UTC()
	for i := range response.Results {
		if value := response.Results[i].Value; value != nil {
			if value.MeasuredAt.After(readAt) {
				planOwnerUnavailable(w)
				return
			}
			value.ReadAt = timestamp{readAt}
		}
	}
	payload, err := json.Marshal(response)
	if err != nil || ctx.Err() != nil {
		planOwnerUnavailable(w)
		return
	}
	if len(payload) > maxOwnerBodyBytes {
		http.Error(w, "readback response too large", http.StatusRequestEntityTooLarge)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(payload)
}

func (o jobReadOwner) readItem(item workloadReadItem, selector jobSelector, current jobledger.Pair, key jobledger.Key, record *jobledger.OutcomeRecord) wireResult {
	result := wireResult{ItemID: item.ItemID, Target: item.Target, Kind: item.Kind, Result: statusevidence.Unavailable}
	if record == nil || record.Ticket.Key != key || record.Ticket.Scope != o.scope ||
		record.Ticket.DefinitionDigest != selector.RunDefinitionDigest || record.Outcome.ExecutionEvidenceRef != selector.ExecutionRef ||
		record.Ticket.Pair.Generation > current.Generation || record.Ticket.Pair.Revision > current.Revision {
		result.Result = statusevidence.MissingOrMismatch
		return result
	}
	ticket, outcome, slot := record.Ticket, record.Outcome, record.Ticket.Slot
	bindings := make([]bindingData, 0, len(outcome.Bindings))
	for _, item := range outcome.Bindings {
		bindings = append(bindings, bindingData(item))
	}
	if outcome.State != jobledger.Succeeded && outcome.State != jobledger.Failed {
		return result
	}
	data, err := json.Marshal(jobData{
		RunKey: key.RunKey, RunDefinitionDigest: ticket.DefinitionDigest, ExecutionEvidenceRef: outcome.ExecutionEvidenceRef,
		SourceGeneration: decimal(ticket.Pair.Generation), SourceRevision: decimal(ticket.Pair.Revision),
		State: string(outcome.State), ImageDigest: ticket.ImageDigest, ClusterID: &slot.ClusterID, NamespaceUID: &slot.NamespaceUID,
		JobName: &slot.Name, JobUID: &record.JobUID, RuntimeImageDigest: &outcome.RuntimeImageDigest,
		CompletedAt: &timestamp{outcome.CompletedAt}, Bindings: bindings,
	})
	if err != nil || decodeJob(data, statusevidence.ReadItem{ComponentID: key.ComponentID, RunKey: key.RunKey,
		RunDefinitionDigest: selector.RunDefinitionDigest, ExecutionEvidenceRef: selector.ExecutionRef},
		&statusevidence.ReadEvidence{MeasuredAt: outcome.CompletedAt}) != nil {
		return result
	}
	digest, err := jcsDigest(data)
	if err != nil {
		return result
	}
	result.Result = statusevidence.Confirmed
	result.Value = &wireValue{SnapshotID: "job-" + strings.TrimPrefix(digest, "sha256:"),
		MeasuredAt: timestamp{outcome.CompletedAt}, Data: data}
	return result
}
