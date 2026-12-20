// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// The ordinary installation admits base workloads outside policy transitions.
// Match both the active policy and the admission stored on the open fence.
func ManagedHTTPSBasePolicy(target *ioriv1.ControllerTarget, pair workloadfence.Pair) (*ioriv1.TrustedBuildState, error) {
	policy := target.GetTrustedBuildState()
	if policy == nil || len(policy.ProtoReflect().GetUnknown()) != 0 || policy.GetMode() != "base" ||
		policy.GetAssignmentGeneration() != pair.Generation || policy.GetGeneration() < 0 || policy.GetTransitionOpen() ||
		policy.GetTransition() != nil || target.GetActiveTrustedBuildBarrier() != nil || policy.GetPolicyId() != "" ||
		policy.GetPolicyRevision() != "" || policy.GetPolicyDigest() != "" || len(policy.GetRequiredPlatforms()) == 0 {
		return nil, workloadfence.ErrDenied
	}
	return policy, nil
}

// ManagedHTTPSComponent checks the exact accepted declaration before the API
// or the route controller interprets a change to the component's exposure.
func ManagedHTTPSComponent(target *ioriv1.ControllerTarget, digest, id string) (*ioriv1.ComponentSpec, error) {
	snapshot := target.GetCurrent()
	normalized, err := spec.NormalizeV1(snapshot.GetSpec(), snapshot.GetNormalizationVersion())
	if err != nil || normalized.Digest != digest || normalized.Digest != snapshot.GetSpecDigest() || !proto.Equal(normalized.Spec, snapshot.GetSpec()) ||
		len(normalized.Spec.GetComponents()) != 1 || len(snapshot.GetComponentFingerprints()) != 1 {
		return nil, workloadfence.ErrStale
	}
	component := normalized.Spec.GetComponents()[0]
	fingerprint := snapshot.GetComponentFingerprints()[0]
	if fingerprint.GetComponentId() != id || fingerprint.GetFingerprint() != normalized.ComponentFingerprints[id] ||
		component.GetComponentId() != id || (component.GetKind() != "web" && component.GetKind() != "worker") {
		return nil, workloadfence.ErrDenied
	}
	return component, nil
}
