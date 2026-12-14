// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
)

type SlotPodIdentity struct {
	UID, ResourceVersion, ContainerID string
}

// WorkloadSnapshotSlot contains the identities independently observed on the
// applied Deployment and the plan attested by its protected plan owner.
type WorkloadSnapshotSlot struct {
	ClusterID, NamespaceUID, DeploymentUID string
	Epoch                                  int64
	ConfirmedAt                            time.Time
	Plan                                   WorkloadPlan
	Pods                                   []SlotPodIdentity
}

// BindWorkloadSnapshotSlot adds slot provenance at one common measured point.
// It preserves the independently attested runtime facts. It never substitutes
// image or binding claims based on the Kubernetes template or readiness.
func BindWorkloadSnapshotSlot(input WorkloadSnapshot, query WorkloadSnapshotQuery, slot WorkloadSnapshotSlot) (WorkloadSnapshot, error) {
	source, err := CanonicalWorkloadSnapshot(input)
	expected, selectionErr := CanonicalWorkloadSelection(query.WorkloadSelection)
	at := query.ObservedAt
	plan := slot.Plan
	if err != nil || selectionErr != nil || !validSnapshotTime(at) || !validSnapshotTime(slot.ConfirmedAt) ||
		at.Before(source.ValidFrom) || at.After(source.ValidThrough) || slot.ConfirmedAt.Before(source.MeasuredAt) ||
		source.InstallationID != expected.InstallationID || source.Scope != expected.Scope ||
		source.TargetID != expected.TargetID || source.ComponentID != expected.ComponentID ||
		!slices.Equal(source.InstanceIDs, expected.InstanceIDs) || !referencePattern.MatchString(slot.DeploymentUID) ||
		plan.Scope != expected.Scope || plan.ComponentID != expected.ComponentID || plan.ClusterID != slot.ClusterID ||
		plan.NamespaceUID != slot.NamespaceUID || !wireIDPattern.MatchString(plan.ProfileID) || slot.Epoch < 1 {
		return WorkloadSnapshot{}, ErrInvalidWorkloadSnapshot
	}

	item := statusevidence.ReadItem{Kind: statusevidence.KindInstances, ComponentID: expected.ComponentID, InstanceIDs: expected.InstanceIDs}
	data, instances, err := validateInstances(source.Data, item)
	if err != nil || data.SlotEpoch != nil || data.ClusterID != slot.ClusterID || data.NamespaceUID != slot.NamespaceUID ||
		len(slot.Pods) != len(data.Instances) {
		return WorkloadSnapshot{}, ErrInvalidWorkloadSnapshot
	}
	pods := slices.Clone(slot.Pods)
	slices.SortFunc(pods, func(a, b SlotPodIdentity) int { return strings.Compare(a.UID, b.UID) })
	bindings := slices.Clone(plan.Bindings)
	slices.SortFunc(bindings, func(a, b statusevidence.Binding) int { return strings.Compare(a.Slot, b.Slot) })
	for i, fact := range data.Instances {
		pod, instance := pods[i], instances[i]
		if fact.PodUID != pod.UID || fact.PodResourceVersion != pod.ResourceVersion || fact.ContainerID != pod.ContainerID ||
			fact.WorkloadUID != slot.DeploymentUID || !instance.Ready || instance.Generation != expected.Scope.AssignmentGeneration ||
			instance.Revision != expected.Scope.SpecRevision || instance.ProfileID != plan.ProfileID ||
			instance.LaunchPlanDigest != plan.LaunchPlanDigest || !slices.Equal(instance.Bindings, bindings) {
			return WorkloadSnapshot{}, ErrInvalidWorkloadSnapshot
		}
	}
	epoch := decimal(slot.Epoch)
	data.SlotEpoch = &epoch
	bound, err := json.Marshal(data)
	if err != nil {
		return WorkloadSnapshot{}, ErrInvalidWorkloadSnapshot
	}
	originalID := source.SnapshotID
	source.MeasuredAt = slot.ConfirmedAt.UTC()
	source.ValidFrom, source.ValidThrough = at.UTC(), at.UTC()
	source.Data = bound
	// Different point selections and different original observations have
	// different immutable IDs, even if their runtime payloads happen to match.
	canonical, err := json.Marshal(struct {
		OriginalID string
		Snapshot   WorkloadSnapshot
	}{originalID, source})
	if err != nil {
		return WorkloadSnapshot{}, ErrInvalidWorkloadSnapshot
	}
	hash := sha256.Sum256(canonical)
	source.SnapshotID = "slot-" + hex.EncodeToString(hash[:])
	return source, nil
}
