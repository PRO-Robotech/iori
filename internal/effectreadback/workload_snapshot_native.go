// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"encoding/json"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
)

// NativeWorkloadSnapshotInput carries a complete measurement of the selected
// Pods from the trusted workload observer. ResourceVersion is the Pod LIST
// version. SnapshotID identifies this measurement across publication retries.
type NativeWorkloadSnapshotInput struct {
	WorkloadSelection
	SnapshotID                               string
	MeasuredAt, ValidFrom, ValidThrough      time.Time
	ClusterID, NamespaceUID, ResourceVersion string
	Instances                                []NativeWorkloadInstance
}

// NativeWorkloadInstance joins the verified runtime facts to the observed Pod,
// node and container. Bindings identify the logical declaration slots.
type NativeWorkloadInstance struct {
	statusevidence.Instance
	PodResourceVersion, NodeUID, ContainerID, RuntimeStateVersion string
}

// NewNativeWorkloadSnapshot builds immutable instances evidence for Pods whose
// execution the observer verified on the native linux/amd64 profile.
func NewNativeWorkloadSnapshot(input NativeWorkloadSnapshotInput) (WorkloadSnapshot, error) {
	if len(input.Instances) == 0 || len(input.Instances) != len(input.InstanceIDs) || len(input.Instances) > maxPayloadInstances ||
		!utf8.ValidString(input.ResourceVersion) {
		return WorkloadSnapshot{}, ErrInvalidWorkloadSnapshot
	}
	data := instancesData{
		ClusterID: input.ClusterID, NamespaceUID: input.NamespaceUID, ResourceVersion: input.ResourceVersion,
		Instances: make([]instanceData, 0, len(input.Instances)),
	}
	variant := ""
	platform := platformData{OS: "linux", Architecture: "amd64", Variant: &variant}
	ready := true
	for _, instance := range input.Instances {
		backend := statusevidence.Backend{ClusterID: input.ClusterID, NamespaceUID: input.NamespaceUID, PodUID: instance.InstanceID}
		if !instance.Ready || !instance.RuntimeImageVerified || instance.Backend != backend ||
			instance.Generation != input.Scope.AssignmentGeneration || instance.Revision != input.Scope.SpecRevision ||
			instance.ProfileID == "" || len(instance.Bindings) > maxPayloadBindings ||
			!utf8.ValidString(instance.PodResourceVersion) || !utf8.ValidString(instance.ContainerID) || !utf8.ValidString(instance.RuntimeStateVersion) {
			return WorkloadSnapshot{}, ErrInvalidWorkloadSnapshot
		}
		bindings := make([]bindingData, 0, len(instance.Bindings))
		for _, binding := range instance.Bindings {
			bindings = append(bindings, bindingData{Kind: binding.Kind, ID: binding.ID, Version: binding.Version, Slot: binding.Slot})
		}
		profileID := instance.ProfileID
		data.Instances = append(data.Instances, instanceData{
			InstanceID: instance.InstanceID, PodUID: backend.PodUID, PodResourceVersion: instance.PodResourceVersion,
			WorkloadUID: instance.WorkloadUID, NodeUID: instance.NodeUID, ContainerID: instance.ContainerID, RuntimeStateVersion: instance.RuntimeStateVersion,
			Generation: decimal(instance.Generation), Revision: decimal(instance.Revision), Ready: &ready,
			ImageDigest: instance.ImageDigest, RuntimeImageDigest: instance.RuntimeImageDigest, Platform: platform,
			AppliedFingerprint: instance.AppliedFingerprint, LaunchPlanDigest: instance.LaunchPlanDigest, Bindings: bindings, ProfileID: &profileID,
		})
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return WorkloadSnapshot{}, ErrInvalidWorkloadSnapshot
	}
	snapshot, err := CanonicalWorkloadSnapshot(WorkloadSnapshot{
		WorkloadSelection: input.WorkloadSelection, SnapshotID: input.SnapshotID, MeasuredAt: input.MeasuredAt,
		ValidFrom: input.ValidFrom, ValidThrough: input.ValidThrough, Data: raw,
	})
	if err != nil {
		return WorkloadSnapshot{}, ErrInvalidWorkloadSnapshot
	}
	return snapshot, nil
}
