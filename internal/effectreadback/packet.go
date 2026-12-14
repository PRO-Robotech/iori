// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"encoding/json"
	"regexp"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

var (
	applicationIDPattern = regexp.MustCompile(`^iap-[0-9a-hjkmnp-tv-z]{17}$`)
	environmentIDPattern = regexp.MustCompile(`^ien-[0-9a-hjkmnp-tv-z]{17}$`)
	componentIDPattern   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

type wireAddress struct {
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
	EnvironmentID string `json:"environmentId"`
}

type wireScope struct {
	InstallationID         string      `json:"installationId"`
	Address                wireAddress `json:"address"`
	AssignmentGeneration   decimal     `json:"assignmentGeneration"`
	SpecRevision           decimal     `json:"specRevision"`
	ProtectedTargetsDigest string      `json:"protectedTargetsDigest"`
}

func newWireScope(installation string, scope statusevidence.Scope) (wireScope, error) {
	if scope.SpecRevision < 1 {
		return wireScope{}, errMalformedEvidence
	}
	return newWireFenceScope(installation, scope)
}

func newWireFenceScope(installation string, scope statusevidence.Scope) (wireScope, error) {
	address := scope.Address
	if scope.AssignmentGeneration < 1 || scope.SpecRevision < 0 || !wireDigestPattern.MatchString(scope.ProtectedTargetsDigest) ||
		!referencePattern.MatchString(address.AccountID) || !referencePattern.MatchString(address.ProjectID) ||
		!applicationIDPattern.MatchString(address.ApplicationID) || !environmentIDPattern.MatchString(address.EnvironmentID) {
		return wireScope{}, errMalformedEvidence
	}
	return wireScope{
		InstallationID: installation,
		Address: wireAddress{AccountID: address.AccountID, ProjectID: address.ProjectID,
			ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID},
		AssignmentGeneration: decimal(scope.AssignmentGeneration), SpecRevision: decimal(scope.SpecRevision),
		ProtectedTargetsDigest: scope.ProtectedTargetsDigest,
	}, nil
}

type wireRequest struct {
	Version   int        `json:"version"`
	RequestID string     `json:"requestId"`
	Scope     wireScope  `json:"scope"`
	Items     []wireItem `json:"items"`
}

type wireItem struct {
	ItemID   string            `json:"itemId"`
	Target   store.FenceTarget `json:"target"`
	Kind     string            `json:"kind"`
	Selector any               `json:"selector"`
}

type wireResponse struct {
	Version   int          `json:"version"`
	RequestID string       `json:"requestId"`
	Scope     wireScope    `json:"scope"`
	Results   []wireResult `json:"results"`
}

type wireResult struct {
	ItemID string            `json:"itemId"`
	Target store.FenceTarget `json:"target"`
	Kind   string            `json:"kind"`
	Result string            `json:"result"`
	Value  *wireValue        `json:"value,omitempty"`
}

type wireValue struct {
	SnapshotID   string          `json:"snapshotId"`
	MeasuredAt   timestamp       `json:"measuredAt"`
	ReadAt       timestamp       `json:"readAt"`
	ValidFrom    *timestamp      `json:"validFrom,omitempty"`
	ValidThrough *timestamp      `json:"validThrough,omitempty"`
	Data         json.RawMessage `json:"data"`
}

type instanceSelector struct {
	ComponentID string    `json:"componentId"`
	InstanceIDs []string  `json:"instanceIds"`
	ObservedAt  timestamp `json:"observedAt"`
}

type routeSelector struct {
	Ref               selectorRef `json:"ref"`
	ComponentID       string      `json:"componentId,omitempty"`
	RemovedAtRevision decimal     `json:"removedAtRevision,omitempty"`
	SnapshotID        string      `json:"destinationSnapshotId"`
}

type selectorRef struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

type jobSelector struct {
	ComponentID         string `json:"componentId"`
	RunKey              string `json:"runKey"`
	RunDefinitionDigest string `json:"runDefinitionDigest"`
	ExecutionRef        string `json:"executionEvidenceRef"`
}

func selectorFor(item statusevidence.ReadItem, revision int64) (wireItem, error) {
	if !wireIDPattern.MatchString(item.ID) || (item.Kind != statusevidence.KindRetiredRoute && !componentIDPattern.MatchString(item.ComponentID)) {
		return wireItem{}, errMalformedEvidence
	}
	if item.ComponentKind != "" && item.Kind != statusevidence.KindRetiredWorkload {
		return wireItem{}, errMalformedEvidence
	}
	wire := wireItem{ItemID: item.ID, Kind: item.Kind}
	switch item.Kind {
	case statusevidence.KindInstances:
		if item.ObservedAt.IsZero() || len(item.InstanceIDs) < 1 || len(item.InstanceIDs) > maxPayloadInstances {
			return wireItem{}, errMalformedEvidence
		}
		seen := make(map[string]struct{}, len(item.InstanceIDs))
		for _, id := range item.InstanceIDs {
			if _, duplicate := seen[id]; duplicate || !wireIDPattern.MatchString(id) {
				return wireItem{}, errMalformedEvidence
			}
			seen[id] = struct{}{}
		}
		wire.Selector = instanceSelector{ComponentID: item.ComponentID, InstanceIDs: item.InstanceIDs, ObservedAt: timestamp{item.ObservedAt}}
	case statusevidence.KindRoute, statusevidence.KindRetiredRoute:
		if !referencePattern.MatchString(item.RouteID) || !referencePattern.MatchString(item.RouteVersion) || !wireIDPattern.MatchString(item.SnapshotID) {
			return wireItem{}, errMalformedEvidence
		}
		if item.Kind == statusevidence.KindRetiredRoute {
			if item.ComponentID != "" || item.RemovedAtRevision < 1 || item.RemovedAtRevision > revision {
				return wireItem{}, errMalformedEvidence
			}
		} else if item.RemovedAtRevision != 0 {
			return wireItem{}, errMalformedEvidence
		}
		wire.Selector = routeSelector{Ref: selectorRef{ID: item.RouteID, Version: item.RouteVersion}, ComponentID: item.ComponentID,
			RemovedAtRevision: decimal(item.RemovedAtRevision), SnapshotID: item.SnapshotID}
	case statusevidence.KindRetiredWorkload:
		selector := retiredWorkloadSelector{
			ComponentID: item.ComponentID, ComponentKind: item.ComponentKind,
			RemovedAtRevision: decimal(item.RemovedAtRevision), SnapshotID: item.SnapshotID,
		}
		if !selector.valid(revision) {
			return wireItem{}, errMalformedEvidence
		}
		wire.Selector = selector
	case statusevidence.KindJob:
		if !referencePattern.MatchString(item.RunKey) || !wireDigestPattern.MatchString(item.RunDefinitionDigest) ||
			!wireIDPattern.MatchString(item.ExecutionEvidenceRef) {
			return wireItem{}, errMalformedEvidence
		}
		wire.Selector = jobSelector{ComponentID: item.ComponentID, RunKey: item.RunKey,
			RunDefinitionDigest: item.RunDefinitionDigest, ExecutionRef: item.ExecutionEvidenceRef}
	default:
		return wireItem{}, errMalformedEvidence
	}
	return wire, nil
}

func targetClass(kind string) string {
	switch kind {
	case statusevidence.KindInstances, statusevidence.KindRetiredWorkload:
		return "workloads"
	case statusevidence.KindRoute, statusevidence.KindRetiredRoute:
		return "routes"
	case statusevidence.KindJob:
		return "jobs"
	default:
		return ""
	}
}

func decodeResponse(raw []byte, request wireRequest) (wireResponse, error) {
	var reply wireResponse
	if err := decodeObject(raw, &reply); err != nil || reply.Version != request.Version || reply.RequestID != request.RequestID ||
		reply.Scope != request.Scope || len(reply.Results) != len(request.Items) {
		return wireResponse{}, errMalformedEvidence
	}
	return reply, nil
}

func applyResponse(raw []byte, request wireRequest, items []placedItem, results []statusevidence.ReadEvidence) error {
	reply, err := decodeResponse(raw, request)
	if err != nil {
		return err
	}
	wanted := make(map[string]placedItem, len(items))
	for _, item := range items {
		wanted[item.input.ID] = item
	}
	for _, wire := range reply.Results {
		item, ok := wanted[wire.ItemID]
		if !ok || wire.Kind != item.wire.Kind || wire.Target != item.wire.Target {
			return errMalformedEvidence
		}
		delete(wanted, wire.ItemID)
		row := statusevidence.ReadEvidence{ID: wire.ItemID, Kind: wire.Kind, Target: wire.Target, Result: wire.Result}
		switch wire.Result {
		case statusevidence.Confirmed:
			if err := decodeValue(wire.Value, item.input, &row); err != nil {
				return err
			}
			if wire.Kind == statusevidence.KindRetiredWorkload && !item.confirmsWorkloadRetirement(request.Scope, row.WorkloadRetirement) {
				return errMalformedEvidence
			}
		case statusevidence.MissingOrMismatch, statusevidence.Unavailable:
			if wire.Value != nil {
				return errMalformedEvidence
			}
		default:
			return errMalformedEvidence
		}
		results[item.index] = row
	}
	return nil
}

func decodeValue(value *wireValue, item statusevidence.ReadItem, row *statusevidence.ReadEvidence) error {
	if value == nil || !wireIDPattern.MatchString(value.SnapshotID) || value.MeasuredAt.IsZero() ||
		value.ReadAt.Before(value.MeasuredAt.Time) || len(value.Data) == 0 ||
		(value.ValidFrom == nil) != (value.ValidThrough == nil) {
		return errMalformedEvidence
	}
	if item.SnapshotID != "" && value.SnapshotID != item.SnapshotID {
		return errMalformedEvidence
	}
	row.SnapshotID, row.MeasuredAt, row.ReadAt = value.SnapshotID, value.MeasuredAt.Time, value.ReadAt.Time
	if value.ValidFrom != nil {
		if (item.Kind != statusevidence.KindInstances && item.Kind != statusevidence.KindRoute) ||
			value.ValidFrom.After(value.ValidThrough.Time) || value.ValidThrough.After(value.MeasuredAt.Time) {
			return errMalformedEvidence
		}
		row.ValidFrom, row.ValidThrough = value.ValidFrom.Time, value.ValidThrough.Time
	}
	return decodeData(value.Data, item, row)
}
