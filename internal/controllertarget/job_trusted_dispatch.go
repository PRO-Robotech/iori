// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"errors"
	"regexp"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/trustedimage"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var jobPolicyPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

type JobTrustedImageChecker interface {
	CheckTrustedImage(context.Context, store.Address, *ioriv1.TrustedBuildState, *ioriv1.ComponentSpec, spec.Image) (time.Time, error)
}

// VerifyTrustedJobAdmission independently checks the live policy and native
// image from the protected Job's immutable reservation at Kubernetes admission.
func (a *JobAuthority) VerifyTrustedJobAdmission(ctx context.Context, admission jobledger.PolicyAdmission,
	key jobledger.Key, definition string, actual spec.Image) error {
	if !admission.Trusted() || actual.Digest != admission.ManifestDigest {
		return jobledger.ErrDenied
	}
	if !admission.Fresh(time.Now()) {
		return jobledger.ErrStale
	}
	query, _, target, err := a.jobDefinition(ctx, admission.Gate, key, definition)
	if err != nil {
		return err
	}
	if err := a.requireCurrentJobFederation(target.ControllerTarget); err != nil {
		return err
	}
	if err := a.confirmJobDispatchAdmission(admission, target); err != nil {
		return err
	}
	policy := proto.CloneOf(target.GetTrustedBuildState())
	until, err := a.checkTrustedJobImage(ctx, key, query.Current, policy, actual)
	if err != nil {
		return err
	}
	readback, err := a.freshJobTarget(ctx, admission.Gate, false)
	if err != nil {
		return err
	}
	now := time.Now()
	if !proto.Equal(readback.current, query.Current) || !proto.Equal(policy, readback.GetTrustedBuildState()) ||
		!admission.Fresh(now) || !now.Before(until) {
		return jobledger.ErrStale
	}
	if err := a.requireCurrentJobFederation(readback.ControllerTarget); err != nil {
		return err
	}
	return a.confirmJobDispatchAdmission(admission, readback)
}

// VerifyJobActivation checks the pin sent by the webhook for a base run.
func (a *JobAuthority) VerifyJobActivation(ctx context.Context, admission jobledger.PolicyAdmission) error {
	if !admission.Gate.Open {
		return jobledger.ErrInvalid
	}
	target, err := a.freshJobTarget(ctx, admission.Gate, false)
	if err != nil {
		return err
	}
	if err := a.requireCurrentJobFederation(target.ControllerTarget); err != nil {
		return err
	}
	if admission.ActivationBundleDigest != "" {
		return a.confirmJobDispatchAdmission(admission, target)
	}
	return compareJobActivationDigest(admission, target)
}

func (a *JobAuthority) confirmJobDispatchAdmission(admission jobledger.PolicyAdmission, target verifiedJobTarget) error {
	if err := a.confirmJobPolicyAdmission(admission, target.GetTrustedBuildState()); err != nil {
		return err
	}
	return compareJobActivationDigest(admission, target)
}

func compareJobActivationDigest(admission jobledger.PolicyAdmission, target verifiedJobTarget) error {
	actual, err := jobActivationDigest(admission.Gate, target)
	if err != nil {
		return err
	}
	if actual != admission.ActivationBundleDigest {
		return jobledger.ErrStale
	}
	return nil
}

func jobActivationDigest(gate jobledger.Gate, target verifiedJobTarget) (string, error) {
	pin := target.GetActiveTrustedBuildBarrier()
	if target.GetTrustedBuildState().GetTransition() == nil {
		if pin != nil {
			return "", jobledger.ErrDenied
		}
		return "", nil
	}
	if _, err := publishedTransition(target.ControllerTarget, gate.Scope.InstallationID, gate.Scope.Address, gate.ControllerID); err != nil {
		return "", jobledger.ErrDenied
	}
	if pin == nil || len(pin.ProtoReflect().GetUnknown()) != 0 || !jwsv1.ValidID(pin.GetOperationId()) ||
		!digestPattern.MatchString(pin.GetBundleDigest()) || pin.GetExpiresAt() == nil || pin.GetExpiresAt().CheckValid() != nil ||
		pin.GetExpiresAt().GetSeconds() <= 0 || pin.GetExpiresAt().GetNanos() != 0 {
		return "", jobledger.ErrDenied
	}
	return pin.GetBundleDigest(), nil
}

func (a *JobAuthority) checkTrustedJobImage(ctx context.Context, key jobledger.Key, snapshot *ioriv1.SpecSnapshot,
	policy *ioriv1.TrustedBuildState, actual spec.Image) (time.Time, error) {
	if a.cfg.TrustedImages == nil {
		return time.Time{}, jobledger.ErrUnavailable
	}
	for _, component := range snapshot.GetSpec().GetComponents() {
		if component.GetComponentId() != key.ComponentID {
			continue
		}
		until, err := a.cfg.TrustedImages.CheckTrustedImage(ctx, key.Address, policy, component, actual)
		if errors.Is(err, trustedimage.ErrDenied) {
			return time.Time{}, jobledger.ErrDenied
		}
		until = until.UTC().Truncate(time.Microsecond)
		if err != nil || ctx.Err() != nil || !time.Now().Before(until) {
			return time.Time{}, jobledger.ErrUnavailable
		}
		return until, nil
	}
	return time.Time{}, jobledger.ErrUnavailable
}
