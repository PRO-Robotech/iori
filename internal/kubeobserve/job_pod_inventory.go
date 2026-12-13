// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	jobControllerUIDLabel       = "batch.kubernetes.io/controller-uid"
	jobNameLabel                = "batch.kubernetes.io/job-name"
	legacyJobControllerUIDLabel = "controller-uid"
	legacyJobNameLabel          = "job-name"
)

// ListJobPods returns the direct children of an exact Job and the collection
// resource version of a complete current namespace Pod snapshot. The reader
// needs list access to core Pods in the pinned namespace. It reads without a
// selector so neither missing workload labels nor missing Job labels can hide
// a child. Conflicting references or reserved labels leave the snapshot uncertain.
func (r *PodProvenanceReader) ListJobPods(ctx context.Context, name string, uid UID) (Snapshot, error) {
	if r == nil || r.http == nil || r.deployment != nil {
		return Snapshot{}, ErrInvalidConfig
	}
	if ctx == nil || !protectedJobPodOwnerName.MatchString(name) || !jwsv1.ValidJTI(string(uid)) {
		return Snapshot{}, ErrInvalidJobQuery
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return Snapshot{}, err
	}
	if err := r.verifyNamespace(ctx, credential); err != nil {
		return Snapshot{}, err
	}
	list := Reader{endpoint: r.origin, http: r.http, namespace: r.namespace}
	list.endpoint.Path = r.coreNamespacePath() + "/pods"
	var conflicting bool
	snapshot, err := list.listMatching(ctx, credential, "", func(item podJSON) bool {
		if !possibleJobPod(item, name, uid) {
			return false
		}
		owner, ok := jobPodController(item.Pod, name)
		if !ok || owner.UID != uid || !matchesJobPodLabels(item.labels, name, uid) {
			conflicting = true
		}
		return true
	})
	if err != nil {
		return Snapshot{}, err
	}
	if conflicting {
		return Snapshot{}, ErrPodProvenanceMismatch
	}
	if err := r.verifyNamespace(ctx, credential); err != nil {
		return Snapshot{}, err
	}
	return snapshot, nil
}

func possibleJobPod(pod podJSON, name string, uid UID) bool {
	for _, owner := range pod.OwnerReferences {
		if owner.UID == uid || (owner.Kind == "Job" && owner.Name == name) {
			return true
		}
	}
	return pod.labels[jobControllerUIDLabel] == string(uid) || pod.labels[legacyJobControllerUIDLabel] == string(uid) ||
		pod.labels[jobNameLabel] == name || pod.labels[legacyJobNameLabel] == name
}

func matchesJobPodLabels(labels podLabels, name string, uid UID) bool {
	legacyName, hasLegacyName := labels[legacyJobNameLabel]
	legacyUID, hasLegacyUID := labels[legacyJobControllerUIDLabel]
	return labels[jobNameLabel] == name && labels[jobControllerUIDLabel] == string(uid) &&
		(!hasLegacyName || legacyName == name) && (!hasLegacyUID || legacyUID == string(uid))
}
