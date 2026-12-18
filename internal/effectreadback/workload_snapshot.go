// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
)

// MinWorkloadSnapshotRetention covers the 120s status freshness window, the
// 3s attempt budget and the 5s future clock tolerance.
const MinWorkloadSnapshotRetention = 128 * time.Second

// WorkloadSelection identifies the complete observed Pod set for one scope.
type WorkloadSelection struct {
	InstallationID string
	Scope          statusevidence.Scope
	TargetID       string
	ComponentID    string
	InstanceIDs    []string
}

type WorkloadSnapshotQuery struct {
	WorkloadSelection
	ObservedAt time.Time
}

// WorkloadSnapshot is an immutable observation already measured by the
// workload owner. Read time belongs to the authoritative read-back operation.
type WorkloadSnapshot struct {
	WorkloadSelection
	SnapshotID                          string
	MeasuredAt, ValidFrom, ValidThrough time.Time
	Data                                json.RawMessage
}

// InstanceEvidence decodes the canonical workload payload used by status
// readers, including the applied slot epoch when present.
func (s WorkloadSnapshot) InstanceEvidence() ([]statusevidence.Instance, int64, error) {
	item := statusevidence.ReadItem{Kind: statusevidence.KindInstances, ComponentID: s.ComponentID, InstanceIDs: s.InstanceIDs}
	var evidence statusevidence.ReadEvidence
	if err := decodeInstances(s.Data, item, &evidence); err != nil {
		return nil, 0, err
	}
	return evidence.Instances, evidence.SlotEpoch, nil
}

// PodIdentities returns the Kubernetes versions and containers attested in the
// immutable workload measurement.
func (s WorkloadSnapshot) PodIdentities() ([]SlotPodIdentity, error) {
	item := statusevidence.ReadItem{Kind: statusevidence.KindInstances, ComponentID: s.ComponentID, InstanceIDs: s.InstanceIDs}
	data, _, err := validateInstances(s.Data, item)
	if err != nil {
		return nil, err
	}
	pods := make([]SlotPodIdentity, 0, len(data.Instances))
	for _, instance := range data.Instances {
		pods = append(pods, SlotPodIdentity{
			UID: instance.PodUID, ResourceVersion: instance.PodResourceVersion, ContainerID: instance.ContainerID,
		})
	}
	return pods, nil
}

func CanonicalWorkloadSelection(input WorkloadSelection) (WorkloadSelection, error) {
	if _, err := newWireScope(input.InstallationID, input.Scope); err != nil || !wireIDPattern.MatchString(input.InstallationID) ||
		!referencePattern.MatchString(input.TargetID) || !componentIDPattern.MatchString(input.ComponentID) ||
		len(input.InstanceIDs) == 0 || len(input.InstanceIDs) > maxPayloadInstances {
		return WorkloadSelection{}, errMalformedEvidence
	}
	input.InstanceIDs = slices.Clone(input.InstanceIDs)
	slices.Sort(input.InstanceIDs)
	for i, id := range input.InstanceIDs {
		if !wireIDPattern.MatchString(id) || (i > 0 && input.InstanceIDs[i-1] == id) {
			return WorkloadSelection{}, errMalformedEvidence
		}
	}
	return input, nil
}

// CanonicalWorkloadSnapshot validates the public evidence shape and orders
// sets before storage so a different JSON spelling cannot create a conflict.
func CanonicalWorkloadSnapshot(input WorkloadSnapshot) (WorkloadSnapshot, error) {
	selection, err := CanonicalWorkloadSelection(input.WorkloadSelection)
	if err != nil || !wireIDPattern.MatchString(input.SnapshotID) || len(input.Data) == 0 || len(input.Data) > maxOwnerBodyBytes ||
		!validSnapshotTime(input.MeasuredAt) || !validSnapshotTime(input.ValidFrom) || !validSnapshotTime(input.ValidThrough) ||
		input.ValidFrom.After(input.ValidThrough) || input.ValidThrough.After(input.MeasuredAt) {
		return WorkloadSnapshot{}, errMalformedEvidence
	}
	item := statusevidence.ReadItem{Kind: statusevidence.KindInstances, ComponentID: selection.ComponentID, InstanceIDs: selection.InstanceIDs}
	data, _, err := validateInstances(input.Data, item)
	if err != nil {
		return WorkloadSnapshot{}, err
	}
	slices.SortFunc(data.Instances, func(a, b instanceData) int { return strings.Compare(a.InstanceID, b.InstanceID) })
	for i := range data.Instances {
		slices.SortFunc(data.Instances[i].Bindings, func(a, b bindingData) int {
			return strings.Compare(a.Slot, b.Slot)
		})
	}
	canonical, err := json.Marshal(data)
	if err != nil {
		return WorkloadSnapshot{}, errMalformedEvidence
	}
	input.WorkloadSelection = selection
	input.Data = canonical
	input.MeasuredAt = input.MeasuredAt.UTC()
	input.ValidFrom = input.ValidFrom.UTC()
	input.ValidThrough = input.ValidThrough.UTC()
	return input, nil
}

func validSnapshotTime(t time.Time) bool {
	return !t.IsZero() && t.UTC().Year() > 0 && t.UTC().Year() <= 9999
}
