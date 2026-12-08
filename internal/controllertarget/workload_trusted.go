// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/trustedimage"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var workloadPolicyCoordinate = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var workloadPlatform = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}/[a-z0-9][a-z0-9_-]{0,31}(/[a-z0-9][a-z0-9_-]{0,31})?$`)

type TrustedImageValidator interface {
	CheckTrustedImage(context.Context, store.Address, *ioriv1.TrustedBuildState, *ioriv1.ComponentSpec, spec.Image) (time.Time, error)
}

// AuthorizeWorkloadOpening selects the policy profile from one active snapshot.
func (a *Authority) AuthorizeWorkloadOpening(ctx context.Context, key workloadfence.Key, pair workloadfence.Pair,
	controller string) (workloadfence.OpeningAdmission, error) {
	target, _, err := a.freshTarget(ctx, workloadfence.OpenGate, key, pair, controller)
	if err != nil {
		return workloadfence.OpeningAdmission{}, err
	}
	if target.GetTrustedBuildState().GetMode() == "trusted" {
		admission, err := a.trustedAdmission(target, key, pair, controller)
		if err != nil {
			return workloadfence.OpeningAdmission{}, err
		}
		return workloadfence.OpeningAdmission{Trusted: &admission}, nil
	}
	admission, err := a.baseAdmission(target, key, pair, controller)
	if err != nil {
		return workloadfence.OpeningAdmission{}, err
	}
	return workloadfence.OpeningAdmission{Base: &admission}, nil
}

func (a *Authority) trustedAdmission(target *ioriv1.ControllerTarget, key workloadfence.Key, pair workloadfence.Pair,
	controller string) (workloadfence.TrustedAdmission, error) {
	policy := target.GetTrustedBuildState()
	if a.cfg.TrustedImages == nil || policy == nil || len(policy.ProtoReflect().GetUnknown()) != 0 ||
		policy.GetMode() != "trusted" || policy.TransitionOpen == nil || policy.GetTransitionOpen() ||
		policy.GetAssignmentGeneration() != pair.Generation || policy.GetGeneration() <= 0 ||
		!workloadPolicyCoordinate.MatchString(policy.GetPolicyId()) || !workloadPolicyCoordinate.MatchString(policy.GetPolicyRevision()) ||
		!digestPattern.MatchString(policy.GetPolicyDigest()) {
		return workloadfence.TrustedAdmission{}, workloadfence.ErrUnavailable
	}
	platforms := slices.Clone(policy.GetRequiredPlatforms())
	if len(platforms) == 0 || len(platforms) > 32 {
		return workloadfence.TrustedAdmission{}, workloadfence.ErrUnavailable
	}
	slices.Sort(platforms)
	for i, platform := range platforms {
		if !workloadPlatform.MatchString(platform) || (i > 0 && platforms[i-1] == platform) {
			return workloadfence.TrustedAdmission{}, workloadfence.ErrUnavailable
		}
	}
	admission := workloadfence.TrustedAdmission{Key: key, Pair: pair, ControllerIdentity: controller,
		PolicyID: policy.GetPolicyId(), PolicyRevision: policy.GetPolicyRevision(), PolicyDigest: policy.GetPolicyDigest(),
		PolicyGeneration: policy.GetGeneration(), PlatformsDigest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(strings.Join(platforms, "\n"))))}
	pin := target.GetActiveTrustedBuildBarrier()
	if policy.GetTransition() != nil {
		if a.cfg.Barrier == nil || a.cfg.TransitionBarrier == nil || !validActivationPin(pin) {
			return workloadfence.TrustedAdmission{}, workloadfence.ErrUnavailable
		}
		if _, err := publishedTransition(target, key.InstallationID, key.Address, controller); err != nil {
			return workloadfence.TrustedAdmission{}, workloadfence.ErrUnavailable
		}
		admission.ActivationDigest = pin.GetBundleDigest()
	} else if pin != nil {
		return workloadfence.TrustedAdmission{}, workloadfence.ErrUnavailable
	}
	return admission, nil
}

func (a *Authority) ConfirmTrustedAdmission(ctx context.Context, expected workloadfence.TrustedAdmission) error {
	target, _, err := a.freshTarget(ctx, workloadfence.OpenGate, expected.Key, expected.Pair, expected.ControllerIdentity)
	if err != nil {
		return err
	}
	return a.confirmTrustedAdmission(target, expected)
}

func (a *Authority) confirmTrustedAdmission(target *ioriv1.ControllerTarget, expected workloadfence.TrustedAdmission) error {
	got, err := a.trustedAdmission(target, expected.Key, expected.Pair, expected.ControllerIdentity)
	if err != nil {
		return err
	}
	if got != expected {
		return workloadfence.ErrStale
	}
	return nil
}

// AuthorizeTrustedDispatch checks the immutable native application image
// against fresh OCI provenance. Scale-to-zero commands authorize the current
// declaration and retain the existing template.
func (a *Authority) AuthorizeTrustedDispatch(ctx context.Context, expected workloadfence.TrustedAdmission,
	request workloadfence.WorkRequest, change workloadfence.WorkloadChange) (*workloadfence.TrustedImageDecision, error) {
	if a == nil || request.ComponentID != a.cfg.ComponentID || request.Pair != expected.Pair ||
		request.ControllerIdentity != expected.ControllerIdentity || request.Pair.Revision < 1 {
		return nil, workloadfence.ErrDenied
	}
	target, inventory, err := a.freshTarget(ctx, workloadfence.OpenGate, expected.Key, expected.Pair, expected.ControllerIdentity)
	if err != nil {
		return nil, err
	}
	if err := a.confirmTrustedAdmission(target, expected); err != nil {
		return nil, err
	}
	change, digest, err := workloadfence.NormalizeChange(change)
	if err != nil || digest != request.ChangeDigest || change.Retire != request.Retire || change.Deactivate != request.Deactivate {
		return nil, workloadfence.ErrDenied
	}
	if change.Retire {
		_, err := a.retireChange(target.GetCurrent())
		return nil, err
	}
	if change.Deactivate {
		if a.cfg.ManagedRoute == nil {
			return nil, workloadfence.ErrDenied
		}
		_, err := a.deactivateChange(target, inventory, request.Pair.Revision)
		return nil, err
	}
	declared, err := trustedWorkloadComponent(target.GetCurrent(), request.ComponentID)
	if err != nil {
		return nil, err
	}
	native, err := change.NativeApplicationImage()
	if err != nil {
		return nil, err
	}
	image, err := spec.ParseImage(native)
	if err != nil {
		return nil, workloadfence.ErrDenied
	}
	expires, err := a.cfg.TrustedImages.CheckTrustedImage(ctx, expected.Key.Address, target.GetTrustedBuildState(), declared, image)
	if errors.Is(err, trustedimage.ErrDenied) {
		return nil, workloadfence.ErrDenied
	}
	if err != nil || ctx.Err() != nil || !time.Now().Before(expires) {
		return nil, workloadfence.ErrUnavailable
	}
	confirmed, _, err := a.freshTarget(ctx, workloadfence.OpenGate, expected.Key, expected.Pair, expected.ControllerIdentity)
	if err != nil {
		return nil, err
	}
	if err := a.confirmTrustedAdmission(confirmed, expected); err != nil {
		return nil, err
	}
	if !proto.Equal(confirmed.GetCurrent(), target.GetCurrent()) || !time.Now().Before(expires) {
		return nil, workloadfence.ErrStale
	}
	return &workloadfence.TrustedImageDecision{Admission: expected, ComponentID: request.ComponentID, ChangeDigest: digest,
		DeclaredImage: declared.GetImage(), NativeImage: native, ExpiresAt: expires.UTC().Truncate(time.Microsecond)}, nil
}

func trustedWorkloadComponent(snapshot *ioriv1.SpecSnapshot, componentID string) (*ioriv1.ComponentSpec, error) {
	normalized, err := exactWorkloadDeclaration(snapshot)
	if err != nil {
		return nil, err
	}
	for _, component := range normalized.Spec.GetComponents() {
		if component.GetComponentId() == componentID && (component.GetKind() == "web" || component.GetKind() == "worker") {
			return component, nil
		}
	}
	return nil, workloadfence.ErrDenied
}
