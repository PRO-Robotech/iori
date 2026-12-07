// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"slices"
	"strconv"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

// WorkloadReader corroborates the projection against an independently selected
// plan, runtime IAM, current effect fence and the actual native ACL.
type WorkloadReader struct {
	slot    *WorkloadSlot
	applied *Reader
}

func NewWorkloadReader(slot *WorkloadSlot, applied *Reader) (*WorkloadReader, error) {
	if slot == nil || applied == nil || slot.config.InstallationID != applied.config.InstallationID ||
		slot.config.ProfileDigest != applied.config.ProfileDigest || slot.config.Endpoint != applied.config.Endpoint ||
		!slices.Equal(slot.config.DatabaseMounts, applied.config.DatabaseMounts) {
		return nil, ErrProjectionUnavailable
	}
	return &WorkloadReader{slot: slot, applied: applied}, nil
}

func (r *WorkloadReader) ReadWorkloadProjection(ctx context.Context, q workloadfederation.WorkloadProjectionQuery) (*workloadfederation.WorkloadProjection, error) {
	if r == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrProjectionUnavailable
	}
	slot := r.slot
	pin := slot.pin
	if q.Vault != slot.config.Endpoint || q.FenceTargetID != pin.TargetID || q.Scope.InstallationID != slot.key.InstallationID ||
		q.Scope.ClusterID != pin.ClusterID || q.Scope.AccountID != pin.Address.AccountID || q.Scope.ProjectID != pin.Address.ProjectID ||
		q.Scope.ApplicationID != pin.Address.ApplicationID || q.Scope.EnvironmentID != pin.Address.EnvironmentID ||
		q.Scope.ComponentID != pin.ComponentID || q.ServiceAccountID != pin.ServiceAccountID || q.ClientID != pin.ClientID {
		return nil, nil
	}
	current, err := slot.current(ctx)
	if err != nil || current == nil {
		return nil, err
	}
	if valid, err := slot.active(ctx, current, q); err != nil || !valid {
		return nil, err
	}
	allowed, database, err := slot.authorize(ctx, current)
	if err != nil || !allowed {
		return nil, err
	}
	actual, err := r.applied.ReadVerified(ctx, slot.key, current.rules)
	if err != nil {
		return nil, err
	}
	// Re-read the chosen plan after the independently observed ACL so a plan
	// replacement or changed reservation cannot be confirmed with stale rules.
	newest, err := slot.current(ctx)
	if err != nil || !current.same(newest) {
		return nil, err
	}
	allowed, latestDatabase, err := slot.authorize(ctx, newest)
	if err != nil || !allowed {
		return nil, err
	}
	if !slices.Equal(database, latestDatabase) {
		return nil, ErrProjectionUnavailable
	}
	if valid, err := slot.active(ctx, newest, q); err != nil || !valid {
		return nil, err
	}
	applied := vaultgrant.AppliedProjection{Revision: strconv.FormatInt(actual.Number, 10), Digest: actual.Digest}
	if err := r.applied.ConfirmAppliedCandidate(ctx, slot.key.InstallationID, slot.key.ProfileDigest, slot.key.SubjectID, applied); err != nil {
		return nil, err
	}
	return &workloadfederation.WorkloadProjection{Query: q, Expected: applied, Applied: applied}, nil
}

func (p *workloadCurrent) same(other *workloadCurrent) bool {
	return other != nil && p.scope == other.scope && p.placement == other.placement && p.target == other.target &&
		p.material == other.material && p.acl == other.acl && p.run == other.run &&
		slices.Equal(p.bindings, other.bindings) && slices.Equal(p.database, other.database) && slices.Equal(p.rules, other.rules)
}

// WorkloadInventory adds installed workload slots to the existing complete
// per-subject inventory. One reconciler still owns each native policy slot,
// including multiple environments or components using the stable identity.
type WorkloadInventory struct {
	base  DesiredSource
	slots map[ProjectionKey][]*WorkloadSlot
}

func NewWorkloadInventory(base DesiredSource, slots ...*WorkloadSlot) (*WorkloadInventory, error) {
	if base == nil || len(slots) == 0 {
		return nil, ErrProjectionUnavailable
	}
	inventory := &WorkloadInventory{base: base, slots: make(map[ProjectionKey][]*WorkloadSlot)}
	type coordinate struct {
		address                                  store.Address
		installation, cluster, target, component string
		job                                      bool
	}
	seen := make(map[coordinate]struct{}, len(slots))
	for _, slot := range slots {
		if slot == nil {
			return nil, ErrProjectionUnavailable
		}
		pin := slot.pin
		where := coordinate{address: pin.Address, installation: slot.key.InstallationID, cluster: pin.ClusterID,
			target: pin.TargetID, component: pin.ComponentID, job: slot.job != nil}
		if _, exists := seen[where]; exists {
			return nil, ErrProjectionUnavailable
		}
		seen[where] = struct{}{}
		inventory.slots[slot.key] = append(inventory.slots[slot.key], slot)
	}
	return inventory, nil
}

func (s *WorkloadInventory) ReadDesired(ctx context.Context, key ProjectionKey) (Desired, error) {
	desired, err := s.base.ReadDesired(ctx, key)
	if err != nil || desired.Key != key || ctx.Err() != nil {
		return Desired{}, ErrProjectionUnavailable
	}
	desired.Rules = slices.Clone(desired.Rules)
	for _, slot := range s.slots[key] {
		current, err := slot.current(ctx)
		if err != nil {
			return Desired{}, err
		}
		if current == nil {
			continue
		}
		allowed, _, err := slot.authorize(ctx, current)
		if err != nil || ctx.Err() != nil {
			return Desired{}, ErrProjectionUnavailable
		}
		if allowed {
			desired.Rules = append(desired.Rules, current.rules...)
		}
	}
	return desired, nil
}
