// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strconv"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

// WorkloadReader corroborates the projection against an independently selected
// plan, runtime IAM, current effect fence and the actual native ACL.
type WorkloadReader struct {
	slot     *WorkloadSlot
	applied  *Reader
	metadata *projectionMetadataDependencies
}

type workloadProjectionStage string

const (
	workloadProjectionOpeningSnapshot  workloadProjectionStage = "opening-snapshot"
	workloadProjectionOpeningAuthority workloadProjectionStage = "opening-authority"
	workloadProjectionAppliedACL       workloadProjectionStage = "applied-acl"
	workloadProjectionClosingSnapshot  workloadProjectionStage = "closing-snapshot"
	workloadProjectionClosingAuthority workloadProjectionStage = "closing-authority"
	workloadProjectionConfirmApplied   workloadProjectionStage = "confirming-applied"
)

func NewWorkloadReader(slot *WorkloadSlot, applied *Reader) (*WorkloadReader, error) {
	if slot == nil || applied == nil || slot.jobACL != nil || (slot.deploy != nil && slot.deploy.managedACL != nil) ||
		slot.config.InstallationID != applied.config.InstallationID ||
		slot.config.ProfileDigest != applied.config.ProfileDigest || slot.config.Endpoint != applied.config.Endpoint ||
		slot.config.WorkloadClients[slot.key.SubjectID] != applied.config.WorkloadClients[slot.key.SubjectID] ||
		!slices.Equal(slot.config.DatabaseMounts, applied.config.DatabaseMounts) {
		return nil, ErrProjectionUnavailable
	}
	return &WorkloadReader{slot: slot, applied: applied}, nil
}

func (r *WorkloadReader) ReadWorkloadProjection(ctx context.Context, q workloadfederation.WorkloadProjectionQuery) (_ *workloadfederation.WorkloadProjection, err error) {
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
	stage := workloadProjectionOpeningSnapshot
	defer func() {
		if err != nil {
			slog.Warn("Iori legacy workload projection failed", "stage", string(stage), "reason", workloadProjectionFailureReason(err, ctx.Err()))
		}
	}()
	if r.metadata != nil {
		return r.readProjectionMetadata(ctx, q, &stage)
	}
	current, err := slot.current(ctx)
	if err != nil || current == nil {
		return nil, err
	}
	stage = workloadProjectionOpeningAuthority
	if valid, err := slot.active(ctx, current, q); err != nil || !valid {
		return nil, err
	}
	allowed, database, err := slot.authorize(ctx, current)
	if err != nil || !allowed {
		return nil, err
	}
	stage = workloadProjectionAppliedACL
	actual, err := r.applied.ReadVerified(ctx, slot.key, current.rules)
	if err != nil {
		return nil, err
	}
	// Re-read the chosen plan after the independently observed ACL so a plan
	// replacement or changed reservation cannot be confirmed with stale rules.
	stage = workloadProjectionClosingSnapshot
	newest, err := slot.current(ctx)
	if err != nil || !current.same(newest) {
		return nil, err
	}
	stage = workloadProjectionClosingAuthority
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
	stage = workloadProjectionConfirmApplied
	if err := r.applied.ConfirmAppliedCandidate(ctx, slot.key.InstallationID, slot.key.ProfileDigest, slot.key.SubjectID, applied); err != nil {
		return nil, err
	}
	return &workloadfederation.WorkloadProjection{Query: q, Expected: applied, Applied: applied}, nil
}

func workloadProjectionFailureReason(err, contextErr error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, ErrProjectionNotReady):
		return "not-ready"
	case contextErr == context.DeadlineExceeded:
		return "deadline"
	case contextErr == context.Canceled:
		return "canceled"
	default:
		return "unavailable"
	}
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
	if len(slots) == 0 {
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
			target: pin.TargetID, component: pin.ComponentID, job: slot.job != nil || slot.jobACL != nil}
		if _, exists := seen[where]; exists {
			return nil, ErrProjectionUnavailable
		}
		if siblings := inventory.slots[slot.key]; len(siblings) != 0 &&
			siblings[0].config.WorkloadClients[slot.key.SubjectID] != slot.config.WorkloadClients[slot.key.SubjectID] {
			return nil, ErrProjectionUnavailable
		}
		seen[where] = struct{}{}
		inventory.slots[slot.key] = append(inventory.slots[slot.key], slot)
	}
	return inventory, nil
}

func (s *WorkloadInventory) ReadDesired(ctx context.Context, key ProjectionKey) (Desired, error) {
	return s.readDesired(ctx, key, nil)
}

func (s *WorkloadInventory) readDesired(ctx context.Context, key ProjectionKey, excluded *WorkloadSlot) (Desired, error) {
	if ctx.Err() != nil {
		return Desired{}, ErrProjectionUnavailable
	}
	slots := s.slots[key]
	desired := Desired{Key: key}
	if len(slots) != 0 {
		desired.WorkloadClientID = slots[0].config.WorkloadClients[key.SubjectID]
	}
	if desired.WorkloadClientID == "" {
		if s.base == nil {
			return Desired{}, ErrProjectionUnavailable
		}
		var err error
		desired, err = s.base.ReadDesired(ctx, key)
		if err != nil || desired.Key != key || desired.WorkloadClientID != "" || ctx.Err() != nil {
			return Desired{}, desiredUnavailable(err)
		}
		desired.Rules = slices.Clone(desired.Rules)
	}
	for _, slot := range slots {
		if slot == excluded {
			continue
		}
		rules, err := slot.reconcileRules(ctx)
		if err != nil {
			return Desired{}, err
		}
		desired.Rules = append(desired.Rules, rules...)
	}
	return desired, nil
}

func (s *WorkloadSlot) reconcileRules(ctx context.Context) ([]vaultgrant.ACLProfile, error) {
	if s.jobACL != nil {
		current, err := s.managedJob(ctx)
		if current == nil {
			return nil, err
		}
		return current.rules, err
	}
	if s.deploy != nil && s.deploy.managedACL != nil {
		return s.managedDeploymentRules(ctx)
	}
	current, err := s.current(ctx)
	if err != nil || current == nil {
		return nil, err
	}
	allowed, _, err := s.authorize(ctx, current)
	if err != nil || ctx.Err() != nil {
		return nil, ErrProjectionUnavailable
	}
	if !allowed {
		return nil, nil
	}
	return current.rules, nil
}
