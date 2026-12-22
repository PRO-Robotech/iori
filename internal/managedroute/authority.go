// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package managedroute

import ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"

// BasePolicy is common to the API decision and the controller's independent
// fence check for the automatic HTTPS profile.
func BasePolicy(target *ioriv1.ControllerTarget, generation int64) bool {
	policy := target.GetTrustedBuildState()
	return policy != nil && len(policy.ProtoReflect().GetUnknown()) == 0 && policy.GetMode() == "base" &&
		policy.GetAssignmentGeneration() == generation && policy.GetGeneration() >= 0 && !policy.GetTransitionOpen() &&
		policy.GetTransition() == nil && target.GetActiveTrustedBuildBarrier() == nil && policy.GetPolicyId() == "" &&
		policy.GetPolicyRevision() == "" && policy.GetPolicyDigest() == "" && len(policy.GetRequiredPlatforms()) != 0
}

// Automatic identifies the web declaration whose address belongs to the
// installation. Suspension pauses issuance without transferring the address.
func Automatic(c *ioriv1.ComponentSpec) bool {
	return c.GetKind() == "web" && c.GetRoute() == nil
}
