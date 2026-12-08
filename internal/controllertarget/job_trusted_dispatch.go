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
	query, _, policy, err := a.jobDefinition(ctx, admission.Gate, key, definition)
	if err != nil {
		return err
	}
	if err := a.confirmJobPolicyAdmission(admission, policy); err != nil {
		return err
	}
	policy = proto.CloneOf(policy)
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
	return a.checkJobPublishedTransition(admission.Gate, readback)
}

func (a *JobAuthority) checkJobPublishedTransition(gate jobledger.Gate, target verifiedJobTarget) error {
	if target.GetTrustedBuildState().GetTransition() == nil {
		return nil
	}
	if _, err := publishedTransition(target.ControllerTarget, gate.Scope.InstallationID, gate.Scope.Address, gate.ControllerID); err != nil {
		return jobledger.ErrDenied
	}
	return nil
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
