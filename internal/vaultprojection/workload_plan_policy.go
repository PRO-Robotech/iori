// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// WorkloadPlanPolicy resolves and verifies the complete applied ACL for one
// installed Deployment slot against an uncommitted candidate.
type WorkloadPlanPolicy struct {
	inventory *WorkloadInventory
	slot      *WorkloadSlot
	applied   *Reader
}

func NewWorkloadPlanPolicy(inventory *WorkloadInventory, slot *WorkloadSlot, applied *Reader) (*WorkloadPlanPolicy, error) {
	if inventory == nil || slot == nil || slot.deploy == nil || applied == nil ||
		!slices.Contains(inventory.slots[slot.key], slot) || applied.config.InstallationID != slot.key.InstallationID ||
		applied.config.ProfileDigest != slot.key.ProfileDigest || applied.config.Endpoint != slot.config.Endpoint ||
		applied.config.WorkloadClients[slot.key.SubjectID] != slot.config.WorkloadClients[slot.key.SubjectID] ||
		!slices.Equal(applied.config.DatabaseMounts, slot.config.DatabaseMounts) {
		return nil, ErrProjectionUnavailable
	}
	return &WorkloadPlanPolicy{inventory: inventory, slot: slot, applied: applied}, nil
}

// ReadAppliedDigest checks the exact candidate binding authority and the live,
// WAL-confirmed policy. The candidate replaces its own slot in the complete
// desired inventory without needing an existing approval.
func (p *WorkloadPlanPolicy) ReadAppliedDigest(ctx context.Context, plan *effectreadback.WorkloadPlan) (string, error) {
	if p == nil || p.slot == nil || ctx == nil || ctx.Err() != nil || plan == nil {
		return "", ErrProjectionUnavailable
	}
	slot := p.slot
	candidate, err := slot.projectionForPlan(plan, "workloads")
	if err != nil {
		return "", err
	}
	desired, err := p.inventory.readDesired(ctx, slot.key, slot)
	if err != nil {
		return "", err
	}
	allowed, _, err := slot.authorizePlan(ctx, candidate, true)
	if err != nil {
		return "", err
	}
	if !allowed {
		return "", ErrProjectionNotReady
	}
	desired.Rules = append(desired.Rules, candidate.rules...)
	compiled, ok := compileProjection(desired, slot.config.Endpoint.KVMount, slot.config.DatabaseMounts...)
	if !ok {
		return "", ErrProjectionUnavailable
	}
	applied, err := p.applied.ReadVerified(ctx, slot.key, candidate.rules)
	if err != nil {
		return "", err
	}
	if applied.Digest != compiled.digest || ctx.Err() != nil {
		return "", ErrProjectionNotReady
	}
	return compiled.digest, nil
}

// WorkloadPlanPolicyEvidence joins the current applied policy for the app and
// the sealed ACL requirements for the selected workload slot.
type WorkloadPlanPolicyEvidence struct {
	Applied      Revision
	ScopedDigest string
}

func (e WorkloadPlanPolicyEvidence) valid() bool {
	return e.Applied.Number > 0 && workloaddelivery.ValidMaterialDigest(e.Applied.Digest) &&
		workloaddelivery.ValidMaterialDigest(e.ScopedDigest)
}

func (e WorkloadPlanPolicyEvidence) matchesPlanSeal(seal string) bool {
	return seal == "" || seal == e.ScopedDigest
}

// ReadManagedPlanPolicy verifies the exact resolved slot against the full
// current inventory, native policy and confirmed journal revision.
func (s *WorkloadInventory) ReadManagedPlanPolicy(ctx context.Context, applied *Reader, current DesiredSource,
	plan *effectreadback.WorkloadPlan,
) (WorkloadPlanPolicyEvidence, error) {
	if s == nil || applied == nil || current == nil || plan == nil || ctx == nil || ctx.Err() != nil {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionUnavailable
	}
	var selected *WorkloadSlot
	for _, slots := range s.slots {
		for _, slot := range slots {
			pin := slot.pin
			if pin.Address == plan.Scope.Address && pin.ComponentID == plan.ComponentID && pin.TargetID == plan.Target.TargetID &&
				pin.ClusterID == plan.ClusterID && pin.ProfileID == plan.ProfileID {
				if selected != nil || slot.deploy == nil || slot.deploy.managedACL == nil {
					return WorkloadPlanPolicyEvidence{}, ErrProjectionUnavailable
				}
				selected = slot
			}
		}
	}
	policy, err := NewWorkloadPlanPolicy(s, selected, applied)
	if err != nil {
		return WorkloadPlanPolicyEvidence{}, err
	}
	candidate, err := selected.projectionForPlan(plan, "workloads")
	if err != nil {
		return WorkloadPlanPolicyEvidence{}, err
	}
	return policy.readManagedApplied(ctx, candidate, current)
}

func (p *WorkloadPlanPolicy) readManagedApplied(ctx context.Context, candidate *workloadCurrent, current DesiredSource) (WorkloadPlanPolicyEvidence, error) {
	slot := p.slot
	derived, err := slot.managedDeployment(ctx)
	if err != nil {
		return WorkloadPlanPolicyEvidence{}, err
	}
	if derived == nil || derived.scope != candidate.scope {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionNotReady
	}
	key := slot.key
	desired := Desired{Key: key, WorkloadClientID: slot.pin.ClientID, Rules: candidate.rules}
	compiled, exact := compileProjection(desired, slot.config.Endpoint.KVMount, slot.config.DatabaseMounts...)
	desired.Rules = derived.rules
	observed, verified := compileProjection(desired, slot.config.Endpoint.KVMount, slot.config.DatabaseMounts...)
	if !exact || !verified || compiled != observed {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionNotReady
	}
	allowed, _, err := slot.authorizePlan(ctx, candidate, true)
	if err != nil {
		return WorkloadPlanPolicyEvidence{}, err
	}
	if !allowed {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionNotReady
	}
	inventory, err := current.ReadDesired(ctx, key)
	if err != nil || inventory.Key != key || inventory.WorkloadClientID != slot.pin.ClientID {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionUnavailable
	}
	complete, ok := compileProjection(inventory, slot.config.Endpoint.KVMount, slot.config.DatabaseMounts...)
	if !ok {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionUnavailable
	}
	applied, err := p.applied.ReadVerified(ctx, key, candidate.rules)
	if err != nil {
		return WorkloadPlanPolicyEvidence{}, err
	}
	evidence := WorkloadPlanPolicyEvidence{
		Applied: applied, ScopedDigest: slot.scopedPolicyDigest(compiled.policy),
	}
	if applied.Digest != complete.digest || !evidence.matchesPlanSeal(candidate.acl) || ctx.Err() != nil {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionNotReady
	}
	return evidence, nil
}

func (s *WorkloadSlot) scopedPolicyDigest(policy string) string {
	pin, key := s.pin, s.key
	address := pin.Address
	fields := []string{
		"iori-vault-workload-slot-policy-v1", key.InstallationID, key.ProfileDigest, key.SubjectID,
		pin.ClusterID, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID,
		pin.TargetID, pin.ComponentID, pin.ProfileID, pin.ProfileDigest, pin.NamespaceUID, pin.ServiceAccountUID, policy,
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(strings.Join(fields, "\x00"))))
}
