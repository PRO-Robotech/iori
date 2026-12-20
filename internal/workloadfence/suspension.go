// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"bytes"
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

// ObserveSuspension verifies a committed ordinary scale-to-zero before and
// after an independent read of the reconciled Deployment and Pod inventory.
func (r *OpenFenceReader) ObserveSuspension(ctx context.Context, address store.Address, pair Pair, component string,
	verify func(context.Context, Key, ObjectState, []byte) error,
) (time.Time, error) {
	if r == nil || ctx == nil || !r.AllowsAddress(address) || !pair.valid() || pair.Revision < 1 ||
		!identityPattern.MatchString(component) || verify == nil {
		return time.Time{}, ErrInvalid
	}
	journal, ok := r.journal.(installedCommandReader)
	if !ok {
		return time.Time{}, ErrUnavailable
	}
	key := r.key
	key.Address = address
	first, err := r.journal.Read(ctx, key, "")
	if err != nil {
		return time.Time{}, err
	}
	fence := first.Fence
	if fence == nil || !validObject(fence.Object) || fence.Object.ClusterID != r.cluster ||
		fence.Object.Namespace != address.AccountID || fence.Object.Name != address.EnvironmentID ||
		fence.Pair != pair || fence.ControllerIdentity != r.controller || fence.State != Open ||
		fence.Pending != nil || fence.Seal != nil || !fence.hasBarrier() || !fence.hasAdmission() || first.ReadAt.Before(fence.InstalledAt) {
		return time.Time{}, ErrStale
	}
	if _, err := validateReadSnapshot(first, key, fence.Object, nil, ""); err != nil {
		return time.Time{}, err
	}
	command, err := latestInstalledCommand(ctx, journal, *fence, component)
	if err != nil {
		return time.Time{}, err
	}
	change := command.Patch.Workload
	request := WorkRequest{ID: command.ID, ControllerIdentity: r.controller, ComponentID: component,
		Pair: pair, ChangeDigest: command.ChangeDigest}
	if command.Pair != pair || command.ControllerIdentity != r.controller || command.Rollout != nil ||
		change.Retire || change.Deactivate || change.Replicas != 0 || command.Patch.Gate != fence.Gate ||
		!request.valid() || command.Patch.Command != commandMarker(key, request, nil) {
		return time.Time{}, ErrStale
	}
	expected := ObjectState{Object: fence.Object, Gate: fence.Gate, Command: fence.LastCommand}
	if err := verify(ctx, key, expected, bytes.Clone(change.Template)); err != nil {
		return time.Time{}, err
	}
	measured := time.Now().UTC()
	last, err := r.journal.Read(ctx, key, "")
	if err != nil {
		return time.Time{}, err
	}
	if _, err := validateReadSnapshot(last, key, fence.Object, nil, ""); err != nil {
		return time.Time{}, err
	}
	if last.Fence == nil || last.Fence.Sequence != fence.Sequence || last.ReadAt.Before(first.ReadAt) || ctx.Err() != nil {
		return time.Time{}, ErrUnavailable
	}
	return measured, nil
}
