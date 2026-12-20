// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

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
	if slot == nil || slot.deploy == nil {
		return nil, ErrProjectionUnavailable
	}
	return newWorkloadPlanPolicy(inventory, slot, applied)
}

func newWorkloadPlanPolicy(inventory *WorkloadInventory, slot *WorkloadSlot, applied *Reader) (*WorkloadPlanPolicy, error) {
	if inventory == nil || slot == nil || applied == nil ||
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

// InventoryRead checks live membership and key history around a synchronous
// read of the complete application inventory supplied by the policy owner.
type InventoryRead func(context.Context, ProjectionKey, DesiredSource) (Desired, error)

// ReadManagedPlanPolicy verifies the exact resolved slot against the full
// current inventory, native policy and confirmed journal revision.
func (s *WorkloadInventory) ReadManagedPlanPolicy(ctx context.Context, applied *Reader, current InventoryRead,
	plan *effectreadback.WorkloadPlan,
) (WorkloadPlanPolicyEvidence, error) {
	if s == nil || applied == nil || current == nil || plan == nil || ctx == nil || ctx.Err() != nil {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionUnavailable
	}
	var selected *WorkloadSlot
	for _, slots := range s.slots {
		for _, slot := range slots {
			pin := slot.pin
			if slot.managesPlanKind(plan.Target.Kind) && pin.Address == plan.Scope.Address &&
				pin.ComponentID == plan.ComponentID && pin.TargetID == plan.Target.TargetID &&
				pin.ClusterID == plan.ClusterID && pin.ProfileID == plan.ProfileID {
				if selected != nil {
					return WorkloadPlanPolicyEvidence{}, ErrProjectionUnavailable
				}
				selected = slot
			}
		}
	}
	policy, err := newWorkloadPlanPolicy(s, selected, applied)
	if err != nil {
		return WorkloadPlanPolicyEvidence{}, err
	}
	candidate, err := selected.projectionForPlan(plan, plan.Target.Kind)
	if err != nil {
		return WorkloadPlanPolicyEvidence{}, err
	}
	if selected.jobACL != nil && len(candidate.database) != 0 {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionUnavailable
	}
	return policy.readManagedApplied(ctx, candidate, current)
}

func (s *WorkloadSlot) managesPlanKind(kind string) bool {
	return kind == "jobs" && s.jobACL != nil || kind == "workloads" && s.deploy != nil && s.deploy.managedACL != nil
}

// managedPlanSnapshot is private to one proof. Derive the selected slot inside
// the membership and key-history checks, once, alongside the sibling rules.
// Its own target, fence and IAM checks are independent of the submitted plan.
type managedPlanSnapshot struct {
	policy   *WorkloadPlanPolicy
	selected *workloadCurrent
}

func (s *managedPlanSnapshot) ReadDesired(ctx context.Context, key ProjectionKey) (Desired, error) {
	slot := s.policy.slot
	if key != slot.key || s.selected != nil {
		return Desired{}, ErrProjectionUnavailable
	}
	// Sibling environments share an application policy, but each has its own
	// target and fences. Verify the selected deployment alongside the other
	// slots. Never publish a partial inventory or reuse it across observations.
	var desired Desired
	var derived *workloadCurrent
	reads, reading := errgroup.WithContext(ctx)
	reads.Go(func() error {
		var err error
		desired, err = s.policy.inventory.readDesired(reading, key, slot)
		return err
	})
	reads.Go(func() error {
		var err error
		if slot.jobACL != nil {
			derived, err = slot.managedJob(reading)
			return err
		}
		derived, err = slot.managedDeployment(reading)
		return err
	})
	if err := reads.Wait(); err != nil {
		return Desired{}, err
	}
	if ctx.Err() != nil {
		return Desired{}, ErrProjectionUnavailable
	}
	if derived == nil {
		return Desired{}, ErrProjectionNotReady
	}
	desired.Rules = append(desired.Rules, derived.rules...)
	s.selected = derived
	return desired, nil
}

func (p *WorkloadPlanPolicy) readManagedApplied(ctx context.Context, candidate *workloadCurrent, current InventoryRead) (_ WorkloadPlanPolicyEvidence, err error) {
	slot := p.slot
	key := slot.key
	stage, started := "inventory", time.Now()
	defer func() {
		if err != nil {
			slog.WarnContext(ctx, "managed workload policy check failed", "stage", stage,
				"reason", workloadProjectionFailureReason(err, ctx.Err()), "elapsed_ms", time.Since(started).Milliseconds())
		}
	}()
	if !p.applied.accepts(ctx, key) {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionUnavailable
	}
	prefetched := p.applied.prefetchAppliedHead(ctx, key)
	defer prefetched.stop()
	snapshot := &managedPlanSnapshot{policy: p}
	inventory, err := current(ctx, key, snapshot)
	if err != nil {
		return WorkloadPlanPolicyEvidence{}, err
	}
	derived := snapshot.selected
	if derived == nil || inventory.Key != key || inventory.WorkloadClientID != slot.pin.ClientID || ctx.Err() != nil {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionUnavailable
	}
	stage = "launch"
	if derived.scope != candidate.scope || !slices.Equal(derived.database, candidate.database) ||
		(slot.jobACL != nil && !slices.Equal(derived.bindings, candidate.bindings)) {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionNotReady
	}
	desired := Desired{Key: key, WorkloadClientID: slot.pin.ClientID, Rules: candidate.rules}
	compiled, exact := compileProjection(desired, slot.config.Endpoint.KVMount, slot.config.DatabaseMounts...)
	desired.Rules = derived.rules
	observed, verified := compileProjection(desired, slot.config.Endpoint.KVMount, slot.config.DatabaseMounts...)
	if !exact || !verified || compiled != observed {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionNotReady
	}
	stage = "candidate-authorization"
	allowed, err := slot.authorizeManagedBindings(ctx, candidate)
	if err != nil {
		return WorkloadPlanPolicyEvidence{}, err
	}
	if !allowed {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionNotReady
	}
	stage = "complete-policy"
	complete, ok := compileProjection(inventory, slot.config.Endpoint.KVMount, slot.config.DatabaseMounts...)
	if !ok {
		return WorkloadPlanPolicyEvidence{}, ErrProjectionUnavailable
	}
	stage = "applied-opening-head"
	head, err := prefetched.readAuthorizedForDigest(ctx, complete.digest)
	if err != nil {
		return WorkloadPlanPolicyEvidence{}, err
	}
	stage = "applied-native-acl"
	if err := p.applied.verifyNativeACL(ctx, key, candidate.rules, head); err != nil {
		return WorkloadPlanPolicyEvidence{}, err
	}
	stage = "applied-closing-head"
	applied, err := p.applied.confirmVerifiedApplied(ctx, key, head)
	if err != nil {
		return WorkloadPlanPolicyEvidence{}, err
	}
	if len(derived.databaseFacts) != 0 {
		stage = "database-source"
		latest, err := slot.readManagedDatabaseBindings(ctx, derived.prepareTarget, candidate.placement)
		if err != nil || !slices.Equal(derived.databaseFacts, latest) {
			return WorkloadPlanPolicyEvidence{}, ErrProjectionUnavailable
		}
	}
	evidence := WorkloadPlanPolicyEvidence{
		Applied: applied, ScopedDigest: slot.scopedPolicyDigest(compiled.policy),
	}
	stage = "seal"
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
