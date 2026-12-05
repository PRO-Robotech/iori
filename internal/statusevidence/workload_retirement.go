// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package statusevidence

import (
	"cmp"
	"fmt"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
)

// The owner confirms a terminal effect under the currently open fence. The
// evidence must be read in the same short window as the reported observation.
const retirementObservationWindow = 5 * time.Second

type workloadRetirementKey struct {
	component string
	revision  int64
}

func (e *evaluator) prepareWorkloadRetirements() ([]ReadItem, error) {
	inputs := e.report.GetWorkloadRetirements()
	if len(inputs) == 0 {
		return nil, nil
	}
	const field = "/report/workloadRetirements"
	if e.report.GetSpecRevision() != e.query.DesiredRevision || !e.query.Now.Before(e.observedAt.Add(Freshness)) {
		return nil, invalid(field, "confirm removals with a fresh report for the current declaration")
	}
	if !store.ValidWorkloadRetirements(e.query.WorkloadRetirements, e.query.MoreWorkloadRetirements, e.query.DesiredRevision) {
		return nil, apierror.Dependency()
	}
	open := make(map[workloadRetirementKey]string, len(e.query.WorkloadRetirements))
	for _, requirement := range e.query.WorkloadRetirements {
		open[workloadRetirementKey{requirement.ComponentID, requirement.RemovedAtRevision}] = requirement.ComponentKind
	}
	items := make([]ReadItem, 0, len(inputs))
	for index, input := range inputs {
		key := workloadRetirementKey{input.GetComponentId(), input.GetRemovedAtRevision()}
		kind, found := open[key]
		if !found || !opaqueID.MatchString(input.GetPlacementSnapshotId()) || strings.Contains(input.GetPlacementSnapshotId(), "~") {
			return nil, invalid(fmt.Sprintf("%s/%d", field, index), "identify an open workload removal and its placement snapshot exactly once")
		}
		delete(open, key)
		item := ReadItem{Kind: KindRetiredWorkload, ComponentID: key.component, ComponentKind: kind,
			RemovedAtRevision: key.revision, SnapshotID: input.GetPlacementSnapshotId()}
		item.ID = e.addItem(item, fmt.Sprintf("%s/%d", field, index))
		items = append(items, item)
	}
	return items, nil
}

func (e *evaluator) evaluateWorkloadRetirements(items []ReadItem) ([]store.StatusWorkloadRetirementEvidence, error) {
	if len(items) == 0 {
		return nil, nil
	}
	protected := make(map[string]bool, len(e.query.ProtectedTargets))
	for _, target := range e.query.ProtectedTargets {
		if target.Kind == "workloads" {
			protected[target.TargetID] = true
		}
	}
	expectedFence := Fence{Generation: e.report.GetAssignmentGeneration(), Revision: e.report.GetSpecRevision()}
	results := make([]store.StatusWorkloadRetirementEvidence, 0, len(items))
	for _, item := range items {
		row := e.rows[item.ID]
		data := row.WorkloadRetirement
		if data == nil || data.ComponentID != item.ComponentID || data.ComponentKind != item.ComponentKind ||
			data.RemovedAtRevision != item.RemovedAtRevision || !digest.MatchString(data.CoverageDigest) ||
			data.InstalledFence == nil || *data.InstalledFence != expectedFence || data.Slots == nil || len(data.Slots) > store.MaxFenceTargets {
			return nil, apierror.Dependency()
		}
		if row.MeasuredAt.After(e.observedAt.Add(retirementObservationWindow)) {
			return nil, invalid(e.fields[item.ID], "use a report timestamp within five seconds of the verified workload removal")
		}
		current := e.configs[expectedFence.Revision][item.ComponentID].spec.GetKind()
		if !validRetiredSlots(data.Slots, protected, oneOf(current, "web", "worker")) {
			return nil, apierror.Dependency()
		}
		results = append(results, store.StatusWorkloadRetirementEvidence{
			ComponentID: item.ComponentID, ComponentKind: item.ComponentKind, RemovedAtRevision: item.RemovedAtRevision,
			SnapshotID: row.SnapshotID, CoverageDigest: data.CoverageDigest, MeasuredAt: row.MeasuredAt,
		})
	}
	return results, nil
}

func validRetiredSlots(slots []WorkloadRetirementSlot, protected map[string]bool, mayAdopt bool) bool {
	var previous WorkloadRetirementSlot
	for _, slot := range slots {
		if !protected[slot.TargetID] || !opaqueID.MatchString(slot.ClusterID) || !opaqueID.MatchString(slot.NamespaceUID) ||
			!opaqueID.MatchString(slot.DeploymentUID) || !oneOf(slot.Disposition, "drained", "never_applied", "adopted") ||
			(slot.Disposition == "adopted" && !mayAdopt) ||
			cmp.Or(cmp.Compare(previous.TargetID, slot.TargetID), cmp.Compare(previous.ClusterID, slot.ClusterID),
				cmp.Compare(previous.NamespaceUID, slot.NamespaceUID), cmp.Compare(previous.DeploymentUID, slot.DeploymentUID)) >= 0 {
			return false
		}
		previous = slot
	}
	return true
}
