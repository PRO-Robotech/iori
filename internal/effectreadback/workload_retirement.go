// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"cmp"
	"encoding/json"
	"slices"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const maxWorkloadRetirementSlots = 256

type retiredWorkloadSelector struct {
	ComponentID       string  `json:"componentId"`
	ComponentKind     string  `json:"componentKind"`
	RemovedAtRevision decimal `json:"removedAtRevision"`
	SnapshotID        string  `json:"placementSnapshotId"`
}

func (selector retiredWorkloadSelector) valid(revision int64) bool {
	return componentIDPattern.MatchString(selector.ComponentID) &&
		(selector.ComponentKind == "web" || selector.ComponentKind == "worker") &&
		selector.RemovedAtRevision > 1 && int64(selector.RemovedAtRevision) <= revision &&
		wireIDPattern.MatchString(selector.SnapshotID)
}

type retiredWorkloadData struct {
	ComponentID       string                    `json:"componentId"`
	ComponentKind     string                    `json:"componentKind"`
	RemovedAtRevision decimal                   `json:"removedAtRevision"`
	InstalledFence    *fenceData                `json:"installedFence"`
	Slots             []retiredWorkloadSlotData `json:"slots"`
	CoverageDigest    string                    `json:"coverageDigest"`
}

type retiredWorkloadSlotData struct {
	TargetID      string `json:"targetId"`
	ClusterID     string `json:"clusterId"`
	NamespaceUID  string `json:"namespaceUid"`
	DeploymentUID string `json:"deploymentUid"`
	Disposition   string `json:"disposition"`
}

type retiredWorkloadSlotIdentity struct {
	TargetID      string `json:"targetId"`
	ClusterID     string `json:"clusterId"`
	NamespaceUID  string `json:"namespaceUid"`
	DeploymentUID string `json:"deploymentUid"`
}

func compareRetiredWorkloadSlotIdentities(a, b retiredWorkloadSlotIdentity) int {
	return cmp.Or(
		cmp.Compare(a.TargetID, b.TargetID),
		cmp.Compare(a.ClusterID, b.ClusterID),
		cmp.Compare(a.NamespaceUID, b.NamespaceUID),
		cmp.Compare(a.DeploymentUID, b.DeploymentUID),
	)
}

// workloadRetirementCoverageDigest validates the slot proof and hashes only
// the identity array shared with the independent placement owner.
func workloadRetirementCoverageDigest(slots []retiredWorkloadSlotData) (string, error) {
	if slots == nil || len(slots) > maxWorkloadRetirementSlots {
		return "", errMalformedEvidence
	}
	identities := make([]retiredWorkloadSlotIdentity, len(slots))
	for i, slot := range slots {
		switch slot.Disposition {
		case "drained", "never_applied", "adopted":
		default:
			return "", errMalformedEvidence
		}
		identities[i] = retiredWorkloadSlotIdentity{
			TargetID: slot.TargetID, ClusterID: slot.ClusterID, NamespaceUID: slot.NamespaceUID, DeploymentUID: slot.DeploymentUID,
		}
	}
	return retiredWorkloadIdentitiesDigest(identities)
}

func retiredWorkloadIdentitiesDigest(identities []retiredWorkloadSlotIdentity) (string, error) {
	for i, identity := range identities {
		if !referencePattern.MatchString(identity.TargetID) || !referencePattern.MatchString(identity.ClusterID) ||
			!referencePattern.MatchString(identity.NamespaceUID) || !referencePattern.MatchString(identity.DeploymentUID) {
			return "", errMalformedEvidence
		}
		if i > 0 && compareRetiredWorkloadSlotIdentities(identities[i-1], identity) >= 0 {
			return "", errMalformedEvidence
		}
	}
	raw, err := json.Marshal(identities)
	if err != nil {
		return "", err
	}
	return jcsDigest(raw)
}

func decodeRetiredWorkload(raw json.RawMessage, item statusevidence.ReadItem, out *statusevidence.ReadEvidence) error {
	var data retiredWorkloadData
	if err := decodeObject(raw, &data); err != nil {
		return err
	}
	if data.ComponentID != item.ComponentID || data.ComponentKind != item.ComponentKind ||
		data.RemovedAtRevision <= 1 || int64(data.RemovedAtRevision) != item.RemovedAtRevision {
		return errMalformedEvidence
	}
	fence, err := data.InstalledFence.evidence()
	if err != nil || fence == nil || fence.Revision < item.RemovedAtRevision {
		return errMalformedEvidence
	}
	digest, err := workloadRetirementCoverageDigest(data.Slots)
	if err != nil || data.CoverageDigest != digest {
		return errMalformedEvidence
	}
	slots := make([]statusevidence.WorkloadRetirementSlot, len(data.Slots))
	for i, slot := range data.Slots {
		slots[i] = statusevidence.WorkloadRetirementSlot{
			TargetID: slot.TargetID, ClusterID: slot.ClusterID, NamespaceUID: slot.NamespaceUID,
			DeploymentUID: slot.DeploymentUID, Disposition: slot.Disposition,
		}
	}
	out.WorkloadRetirement = &statusevidence.WorkloadRetirement{
		ComponentID: data.ComponentID, ComponentKind: data.ComponentKind, RemovedAtRevision: int64(data.RemovedAtRevision),
		InstalledFence: fence, Slots: slots, CoverageDigest: digest,
	}
	return nil
}

func (item placedItem) confirmsWorkloadRetirement(scope wireScope, retirement *statusevidence.WorkloadRetirement) bool {
	if retirement == nil || retirement.InstalledFence == nil || retirement.CoverageDigest != item.coverageDigest ||
		retirement.InstalledFence.Generation != int64(scope.AssignmentGeneration) ||
		retirement.InstalledFence.Revision != int64(scope.SpecRevision) {
		return false
	}
	for _, slot := range retirement.Slots {
		target := store.FenceTarget{Kind: "workloads", TargetID: slot.TargetID}
		if _, found := slices.BinarySearchFunc(item.protectedTargets, target, store.CompareFenceTargets); !found {
			return false
		}
	}
	return true
}
