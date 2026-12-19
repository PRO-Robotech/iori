// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type controllerTargetRevisionConflict struct {
	error
	confirmed snapshot
	receipt   *kubeobserve.WorkloadCreationReceipt
}

func (e *controllerTargetRevisionConflict) Unwrap() error { return e.error }

// Classify only the private GetTarget result, before calling any owner. The
// service reserves this detail on GetTarget for an advance of an active revision.
func classifyControllerTargetRead(err error) error {
	rpc, ok := err.(interface{ GRPCStatus() *status.Status })
	if !ok || !apierror.IsAssignmentConflict(rpc.GRPCStatus()) {
		return err
	}
	return &controllerTargetRevisionConflict{error: err}
}

type nativeDiscoveryAdvance struct {
	candidate targetCandidate
	confirmed snapshot
	receipt   *kubeobserve.WorkloadCreationReceipt
}

func nativeDiscoveryAdvanceFor(candidate targetCandidate, err error) *nativeDiscoveryAdvance {
	// The foreign native workload path can confirm the installed slot's UID
	// against its durable generation and inventory during the new walk.
	if progress, ok := err.(*nativePendingProgress); ok && candidate.foreign &&
		nativePendingSummaryAdvanced(candidate.summary, progress.confirmed.target.GetTarget()) {
		return &nativeDiscoveryAdvance{candidate: candidate, confirmed: progress.confirmed, receipt: progress.receipt}
	}
	var conflict *controllerTargetRevisionConflict
	if !candidate.foreign || candidate.summary.GetMode() != activeMode ||
		candidate.version().Generation != 1 || candidate.version().Revision <= 0 || !errors.As(err, &conflict) {
		return nil
	}
	return &nativeDiscoveryAdvance{candidate: candidate, confirmed: conflict.confirmed, receipt: conflict.receipt}
}

func (a *nativeDiscoveryAdvance) validUntil(deadline time.Time) time.Time {
	if expiry := a.confirmed.target.GetLiveWorkloadIdentity().GetExpiresAt(); expiry != nil && expiry.AsTime().Before(deadline) {
		return expiry.AsTime()
	}
	return deadline
}

func (a *nativeDiscoveryAdvance) checkListing(previous, replacement []targetCandidate) error {
	current := make(map[string]targetCandidate, len(replacement))
	for _, candidate := range replacement {
		current[candidate.address().EnvironmentID] = candidate
	}
	for _, candidate := range previous {
		address := candidate.address()
		fresh, found := current[address.EnvironmentID]
		if !found || fresh.address() != address || fresh.foreign != candidate.foreign ||
			fresh.version().Generation != candidate.version().Generation || fresh.version().Revision < candidate.version().Revision ||
			(candidate.summary.GetMode() == activeMode && fresh.summary.GetMode() != activeMode) {
			return errTargetChanged
		}
		if address != a.candidate.address() {
			continue
		}
		if candidate.summary.GetMode() == pendingMode {
			if !nativePendingSummaryAdvanced(candidate.summary, fresh.summary) ||
				!proto.Equal(fresh.summary, a.confirmed.target.GetTarget()) {
				return errTargetChanged
			}
		} else if !nativeActiveRevisionAdvanced(candidate.summary, fresh.summary) ||
			(a.confirmed.pair.Revision != 0 && fresh.version().Revision != a.confirmed.pair.Revision) {
			return errTargetChanged
		}
	}
	return nil
}

func nativeActiveRevisionAdvanced(before, after *ioriv1.ControllerTargetSummary) bool {
	if before.GetMode() != activeMode || before.GetRevision() <= 0 || after.GetRevision() <= before.GetRevision() ||
		len(before.ProtoReflect().GetUnknown()) != 0 || len(before.GetAddress().ProtoReflect().GetUnknown()) != 0 {
		return false
	}
	next := proto.CloneOf(before)
	next.Revision = after.Revision
	return proto.Equal(next, after)
}

func nativeDiscoveryIdentity(target snapshot, cluster string) bool {
	identity := target.target.GetLiveWorkloadIdentity()
	expiry := identity.GetExpiresAt()
	return identity != nil && len(identity.ProtoReflect().GetUnknown()) == 0 &&
		cluster != "" && identity.GetClusterId() == cluster && identity.GetAudience() != "" &&
		ids.IsValid(identity.GetServiceAccountId(), "sva") && ids.IsValid(identity.GetClientId(), "soc") &&
		expiry != nil && len(expiry.ProtoReflect().GetUnknown()) == 0 && expiry.CheckValid() == nil && time.Now().Before(expiry.AsTime())
}

// Both snapshots came from successful installation target reads. The new
// revision may replace its spec while the active target and its authority stay
// the same. A new walk still has to check its owner with the new revision.
func nativeDiscoveryRevisionAdvanced(before, after snapshot, cluster string) bool {
	if !nativeActiveRevisionAdvanced(before.target.GetTarget(), after.target.GetTarget()) ||
		!nativeDiscoveryIdentity(before, cluster) || !nativeDiscoveryIdentity(after, cluster) {
		return false
	}
	expected := proto.CloneOf(before.target)
	expected.Target.Revision = after.target.Target.Revision
	expected.Current = after.target.Current
	return proto.Equal(expected, after.target)
}

// Only the first read-only discovery pass may inspect a newer pair. It
// returns an error on every mismatch, including a verified advance. Binding an
// owner for an effect always uses the pinned recheck instead.
func (c *Controller) activeDiscoveryRecheck(cluster string) func(context.Context, Enrollment, snapshot) error {
	return func(ctx context.Context, enrollment Enrollment, expected snapshot) error {
		probe := enrollment
		probe.installationPair = pair{}
		fresh, err := c.readTarget(ctx, probe)
		if err != nil {
			return err
		}
		if nativeDiscoveryRevisionAdvanced(expected, fresh, cluster) {
			return &controllerTargetRevisionConflict{error: errTargetChanged, confirmed: fresh}
		}
		if !expected.matchesRecheck(enrollment, fresh) {
			return errTargetChanged
		}
		return ctx.Err()
	}
}

func nativeDiscoveryReadError(err error, alreadyAdvanced bool) error {
	if conflict, ok := err.(*controllerTargetRevisionConflict); ok && alreadyAdvanced {
		return conflict.Unwrap()
	}
	return err
}
