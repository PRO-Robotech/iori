// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ScopedWorkloadObservationTarget is the assignment basis from a verified
// opening. ControllerID is the installed service account ID without its prefix.
type ScopedWorkloadObservationTarget struct {
	Address                            store.Address
	ControllerID, WorkloadTargetID     string
	AssignmentGeneration, SpecRevision int64
	NormalizationVersion               int64
	SpecDigest, ProtectedTargetsDigest string
	TrustedBuildDigest                 string
}

type scopedObservationTimingKey struct{}

type scopedObservationTiming func(stage string)

// WithScopedObservationTiming передаёт локальному допуску приёмник меток
// этапов из фиксированного набора. Приёмник получает только имена этапов.
func WithScopedObservationTiming(ctx context.Context, observe func(stage string)) context.Context {
	return context.WithValue(ctx, scopedObservationTimingKey{}, scopedObservationTiming(observe))
}

func scopedObservationTimingFrom(ctx context.Context) scopedObservationTiming {
	observe, _ := ctx.Value(scopedObservationTimingKey{}).(scopedObservationTiming)
	return observe
}

func (observe scopedObservationTiming) enter(stage string) {
	if observe != nil {
		observe(stage)
	}
}

// ConfirmScopedWorkloadObservation is the read-only admission check for an
// installed owner step. The caller authenticates the private controller attempt,
// verifies the owner profile and exact signed opening or reservation, and wins
// the corresponding one-use CAS before calling this method. It releases the
// reservation or confirmation only after a successful check. This method
// returns no target data and spends no ordinary GetTarget quota.
func (c *Controller) ConfirmScopedWorkloadObservation(ctx context.Context, expected ScopedWorkloadObservationTarget) error {
	if c == nil || c.service == nil || !c.service.AssignmentsEnabled() || ctx == nil || ctx.Err() != nil {
		return apierror.Dependency()
	}
	caller, subject, err := privateControllerAttempt(ctx)
	if err != nil {
		return err
	}
	address := expected.Address
	if subject != expected.ControllerID || caller.actor.AccountID != address.AccountID ||
		!environmentIDPattern.MatchString(address.EnvironmentID) || !validApplicationAddress(applicationAddress(address), address.ApplicationID) ||
		!jwsv1.ValidID(expected.WorkloadTargetID) || expected.AssignmentGeneration <= 0 ||
		expected.SpecRevision <= 0 || expected.NormalizationVersion <= 0 ||
		!sha256DigestPattern.MatchString(expected.SpecDigest) || !sha256DigestPattern.MatchString(expected.ProtectedTargetsDigest) ||
		!sha256DigestPattern.MatchString(expected.TrustedBuildDigest) {
		return apierror.NotFound()
	}

	s := c.service
	timing := scopedObservationTimingFrom(ctx)
	timing.enter("initial_iam")
	if err := s.checkAccess(ctx, caller, "iori_environment:"+address.EnvironmentID, readControllerTarget, ""); err != nil {
		return err
	}
	// The signed opening already supplies the full address. ReadAssignment
	// confirms its Environment and Application in the assignment snapshot.
	initial, mode, err := s.readRegisteredControllerAssignment(ctx, subject, address)
	if err != nil {
		return err
	}
	current, planState, err := s.recheckControllerTarget(ctx, caller, subject, initial, mode)
	if err != nil {
		return err
	}
	timing.enter("exact_target")
	record := current.Latest
	if mode != "active" || planState != "usable" || record.Generation != expected.AssignmentGeneration ||
		record.TargetsDigest != expected.ProtectedTargetsDigest ||
		!slices.Contains(record.Targets, store.FenceTarget{Kind: "workloads", TargetID: expected.WorkloadTargetID}) ||
		!expected.matchesSpec(initial.Current) || !expected.matchesSpec(current.Current) {
		return apierror.NotFound()
	}

	// Use the ordinary target conversion to apply the same stored-state checks
	// and to construct the exact policy representation pinned by the opening.
	target, err := controllerTargetMessage(current, record, mode, planState)
	if err != nil {
		return err
	}
	policy, err := (proto.MarshalOptions{Deterministic: true}).Marshal(&ioriv1.ControllerTarget{
		TrustedBuildState:         target.GetTrustedBuildState(),
		ActiveTrustedBuildBarrier: target.GetActiveTrustedBuildBarrier(),
	})
	if err != nil || ctx.Err() != nil {
		return apierror.Dependency()
	}
	digest := sha256.Sum256(policy)
	if expected.TrustedBuildDigest != "sha256:"+hex.EncodeToString(digest[:]) {
		return apierror.NotFound()
	}
	return nil
}

func (expected ScopedWorkloadObservationTarget) matchesSpec(snapshot *store.Snapshot) bool {
	return snapshot != nil && snapshot.Revision == expected.SpecRevision &&
		snapshot.Digest == expected.SpecDigest && snapshot.NormalizationVersion == expected.NormalizationVersion
}
