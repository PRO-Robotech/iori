// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func validActivationPin(pin *ioriv1.TrustedBuildBarrierActivation) bool {
	return pin != nil && len(pin.ProtoReflect().GetUnknown()) == 0 && jwsv1.ValidID(pin.GetOperationId()) &&
		digestPattern.MatchString(pin.GetBundleDigest()) && pin.GetExpiresAt() != nil &&
		pin.GetExpiresAt().CheckValid() == nil && pin.GetExpiresAt().GetSeconds() > 0 && pin.GetExpiresAt().GetNanos() == 0
}

func (a *Authority) VerifyTransitionOpening(ctx context.Context, key workloadfence.Key, pair workloadfence.Pair,
	controller, activationDigest string, checkpoint workloadfence.TransitionOpeningCheckpoint,
	submission workloadfence.BarrierSubmission) (time.Time, error) {
	target, inventory, err := a.freshTarget(ctx, workloadfence.OpenGate, key, pair, controller)
	if err != nil {
		return time.Time{}, err
	}
	pin := target.GetActiveTrustedBuildBarrier()
	submittedTargets, _, covered := store.CanonicalFenceTargets(submission.Targets)
	if a.cfg.Barrier == nil || a.cfg.TransitionBarrier == nil || !validActivationPin(pin) || pin.GetBundleDigest() != activationDigest ||
		!covered || !slices.Equal(submittedTargets, inventory) || checkpoint.EvidenceRef == "" {
		return time.Time{}, workloadfence.ErrUnavailable
	}
	now := time.Now().UTC()
	if !now.Before(pin.GetExpiresAt().AsTime()) {
		return time.Time{}, workloadfence.ErrStale
	}
	verified, err := verifyPublishedTransitionBarrier(now, transitionOpeningRequest{
		target: target, installation: key.InstallationID, address: key.Address, controller: controller,
		activation: transitionActivation{operationID: pin.GetOperationId(), bundleDigest: pin.GetBundleDigest()},
		checkpoint: transitionOpeningCheckpoint{target: store.FenceTarget{Kind: "workloads", TargetID: key.TargetID},
			closedAt: checkpoint.ClosedAt, measuredAt: checkpoint.MeasuredAt, matchesEvidence: func(ref string) bool {
				suffix, ok := strings.CutPrefix(ref, checkpoint.EvidenceRef+".")
				decoded, decodeErr := base64.RawURLEncoding.Strict().DecodeString(suffix)
				return ok && decodeErr == nil && len(decoded) == sha256.Size
			}},
		observedAt: submission.ObservedAt, proofs: submission.Proofs,
	}, a.cfg.Barrier, a.cfg.TransitionBarrier)
	if err != nil || !verified.expiresAt.Equal(pin.GetExpiresAt().AsTime()) {
		return time.Time{}, workloadfence.ErrDenied
	}
	return verified.expiresAt, nil
}
