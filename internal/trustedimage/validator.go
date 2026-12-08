// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package trustedimage

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var (
	ErrDenied      = errors.New("trusted image is outside the approved OCI decision")
	ErrUnavailable = errors.New("trusted image decision is unavailable")
)

type Registry interface {
	CheckWithPlatformEvidence(context.Context, store.Environment, *ioriv1.ApplicationSpec) (string, time.Time, []registry.ManifestEvidence, error)
}

type Validator struct {
	registry Registry
}

func New(client Registry) *Validator { return &Validator{registry: client} }

// CheckTrustedImage verifies the active policy against the installed registry
// owner and binds the actual native manifest to the declared OCI reference.
// The caller must authenticate the exact active target and use the returned
// expiry and policy epoch at its physical effect boundary.
func (v *Validator) CheckTrustedImage(ctx context.Context, address store.Address, state *ioriv1.TrustedBuildState,
	declared *ioriv1.ComponentSpec, actual spec.Image) (time.Time, error) {
	if v == nil || v.registry == nil || state.GetMode() != "trusted" || state.GetGeneration() <= 0 ||
		state.GetAssignmentGeneration() <= 0 || state.GetPolicyId() == "" || state.GetPolicyRevision() == "" ||
		state.GetPolicyDigest() == "" || len(state.GetRequiredPlatforms()) == 0 || declared.GetComponentId() == "" {
		return time.Time{}, ErrUnavailable
	}
	requested, err := spec.ParseImage(declared.GetImage())
	if err != nil || actual.Digest == "" || actual.Registry != requested.Registry || actual.Repository != requested.Repository {
		return time.Time{}, ErrDenied
	}
	policy := store.TrustedBuildPolicy{ID: state.GetPolicyId(), Revision: state.GetPolicyRevision()}
	environment := store.Environment{Address: address, Platforms: state.GetRequiredPlatforms(),
		TrustedBuild: policy, TrustedBuildGeneration: state.GetGeneration(), TrustedBuildPolicyDigest: state.GetPolicyDigest()}
	application := &ioriv1.ApplicationSpec{Components: []*ioriv1.ComponentSpec{declared}}
	failed, expires, results, err := v.registry.CheckWithPlatformEvidence(ctx, environment, application)
	if err != nil || ctx.Err() != nil {
		return time.Time{}, ErrUnavailable
	}
	if failed == declared.GetComponentId() {
		return time.Time{}, ErrDenied
	}
	if failed != "" || len(results) != 1 || !time.Now().Before(expires) {
		return time.Time{}, ErrUnavailable
	}
	result := results[0]
	decision := result.TrustedBuild
	if result.ComponentID != declared.GetComponentId() || result.ImageReference != declared.GetImage() || decision == nil ||
		decision.Policy != registry.TrustedBuildPolicy(policy) || decision.PolicyDigest != state.GetPolicyDigest() ||
		decision.SubjectDigest != requested.Digest || decision.AttestationDigest == "" || !decision.UsableUntil.Equal(expires) {
		return time.Time{}, ErrUnavailable
	}
	if !slices.ContainsFunc(result.Platforms, func(platform registry.PlatformEvidence) bool { return platform.ManifestDigest == actual.Digest }) {
		return time.Time{}, ErrDenied
	}
	return expires, nil
}
