// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

// WorkloadProfileQuery selects one approved profile in the installation's
// exact protected scope. Status requests always name the profile explicitly.
type WorkloadProfileQuery struct {
	InstallationID string
	Scope          statusevidence.Scope
	Target         store.FenceTarget
	ComponentID    string
	ProfileID      string
}

// WorkloadProfileReader returns nil only for an authoritative missing or
// contradicted profile. Service failures must remain distinguishable from it.
type WorkloadProfileReader interface {
	ReadWorkloadProfile(context.Context, WorkloadProfileQuery) (*WorkloadPlan, error)
}

// CurrentWorkloadProfileReader independently reads the one current profile for
// an exact protected scope. Explicit status profile reads use WorkloadProfileReader.
type CurrentWorkloadProfileReader interface {
	WorkloadProfileReader
	ReadCurrentWorkloadProfile(context.Context, WorkloadProfileQuery) (*WorkloadPlan, error)
}

// WorkloadProfileProposalReader checks a provisional record against local
// material and fresh Effect observations for the independently signed inventory.
type WorkloadProfileProposalReader interface {
	ReadWorkloadProfileProposal(context.Context, WorkloadProfileQuery, string) (*WorkloadPlan, error)
}

// ErrWorkloadProfileProposalInventoryMismatch denotes a freshly bracketed
// inventory different from the signed request. Only the independent signed
// Plan lane can confirm the absence of material for that request.
var ErrWorkloadProfileProposalInventoryMismatch = errors.New("signed workload inventory differs from the protected Effect owner")

// WorkloadProfileVerifier compares a sealed plan to the platform's current
// native identity and Vault metadata. It returns false only on a proven
// mismatch. The upstream owner remains responsible for plan issuance and fence.
type WorkloadProfileVerifier func(context.Context, *WorkloadPlan) (bool, error)

type workloadProfileReader struct {
	upstream           *WorkloadPlanClient
	verify             WorkloadProfileVerifier
	orderedProfileRead bool
	profileProposal    bool
}

// NewWorkloadProfileReader pins a separate read-only credential for the
// platform plan and fence owner. Neither lookup authorizes a write.
func NewWorkloadProfileReader(config WorkloadPlanConfig, verify WorkloadProfileVerifier) (CurrentWorkloadProfileReader, error) {
	if verify == nil {
		return nil, errOwnerConfig
	}
	upstream, err := NewWorkloadPlanClient(config)
	if err != nil {
		return nil, err
	}
	return &workloadProfileReader{upstream: upstream, verify: verify, orderedProfileRead: config.OrderedProfileRead}, nil
}

func NewWorkloadProfileProposalReader(config WorkloadPlanConfig, verify WorkloadProfileVerifier) (WorkloadProfileProposalReader, error) {
	if verify == nil {
		return nil, errOwnerConfig
	}
	upstream, err := newWorkloadPlanClient(config, workloadProfileProposalPath)
	if err != nil {
		return nil, err
	}
	return &workloadProfileReader{upstream: upstream, verify: verify, orderedProfileRead: true, profileProposal: true}, nil
}

func (r *workloadProfileReader) ReadWorkloadProfile(ctx context.Context, query WorkloadProfileQuery) (*WorkloadPlan, error) {
	if r.profileProposal || !wireIDPattern.MatchString(query.ProfileID) {
		return nil, errUnresolvedTarget
	}
	return r.readProfile(ctx, query, "")
}

func (r *workloadProfileReader) ReadCurrentWorkloadProfile(ctx context.Context, query WorkloadProfileQuery) (*WorkloadPlan, error) {
	if query.ProfileID != "" || r.profileProposal {
		return nil, errUnresolvedTarget
	}
	return r.readProfile(ctx, query, "")
}

func (r *workloadProfileReader) ReadWorkloadProfileProposal(ctx context.Context, query WorkloadProfileQuery, signedInventory string) (*WorkloadPlan, error) {
	if !r.profileProposal || !wireIDPattern.MatchString(query.ProfileID) || !wireDigestPattern.MatchString(signedInventory) {
		return nil, errUnresolvedTarget
	}
	return r.readProfile(ctx, query, signedInventory)
}

func (r *workloadProfileReader) readProfile(ctx context.Context, query WorkloadProfileQuery, signedInventory string) (*WorkloadPlan, error) {
	if query.InstallationID != r.upstream.installation || query.Target != r.upstream.target ||
		!componentIDPattern.MatchString(query.ComponentID) {
		return nil, errUnresolvedTarget
	}
	scope, err := newWireScope(query.InstallationID, query.Scope)
	if err != nil {
		return nil, err
	}
	selection := WorkloadPlanQuery{Scope: query.Scope, ComponentID: query.ComponentID, ProfileID: query.ProfileID}
	var before WorkloadFenceObservation
	var plan *WorkloadPlan
	if r.orderedProfileRead {
		kind := workloadPlanKind
		if r.profileProposal {
			kind = workloadProfileProposalKind
		}
		plan, before, err = r.upstream.readPlanWithFence(ctx, scope, selection, kind)
	} else {
		before, err = r.upstream.readOpenWorkloadFence(ctx, scope)
		if err != nil {
			return nil, err
		}
		plan, err = r.upstream.readPlan(ctx, scope, selection)
	}
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, errOwnerUnavailable
	}
	inventoryMatches := !r.profileProposal || before.InventoryDigest == signedInventory
	if plan != nil && inventoryMatches {
		if r.profileProposal && (plan.DirectDelivery == nil || plan.DirectDelivery.FederationTokenAudience == "") {
			return nil, errOwnerUnavailable
		}
		matches, err := r.verify(ctx, plan)
		if err != nil {
			return nil, err
		}
		if !matches {
			plan = nil
		}
	}
	after, err := r.upstream.readOpenWorkloadFence(ctx, scope)
	if err != nil || before.InventoryDigest != after.InventoryDigest || ctx.Err() != nil {
		return nil, errOwnerUnavailable
	}
	if r.profileProposal && (after.SnapshotID == before.SnapshotID || !after.ReadAt.After(before.ReadAt)) {
		return nil, errOwnerUnavailable
	}
	if !inventoryMatches {
		return nil, ErrWorkloadProfileProposalInventoryMismatch
	}
	return plan, nil
}

// profileOwnerValue deliberately projects only status metadata. The plan's
// physical locators, keys, filenames and upstream credentials stay private.
func profileOwnerValue(plan *WorkloadPlan, query WorkloadProfileQuery, now time.Time) *wireValue {
	if plan.Scope != query.Scope || plan.Target != query.Target || plan.ComponentID != query.ComponentID || plan.ProfileID != query.ProfileID {
		return nil
	}
	bindings := make([]bindingData, 0, len(plan.Bindings))
	for _, binding := range plan.Bindings {
		bindings = append(bindings, bindingData{Kind: binding.Kind, ID: binding.ID, Version: binding.Version, Slot: binding.Slot})
	}
	profile := workloadProfileData{
		ProfileID: plan.ProfileID, ClusterID: plan.ClusterID, NamespaceUID: plan.NamespaceUID, ServiceAccountUID: plan.ServiceAccountUID,
		VaultAuthMount: plan.VaultAuthMount, VaultRole: plan.VaultRole, VaultAudience: plan.VaultAudience,
		ACLDigest: plan.ACLDigest, LaunchPlanDigest: plan.LaunchPlanDigest, ProfileDigest: plan.ProfileDigest, Bindings: bindings,
	}
	if direct := plan.DirectDelivery; direct != nil {
		profile.DirectDelivery = &directWorkloadProfileData{
			MaterialDigest: direct.MaterialDigest, SubjectTokenAudience: direct.SubjectTokenAudience,
			FederationTokenAudience: direct.FederationTokenAudience,
		}
	}
	data, err := json.Marshal(profile)
	if err != nil {
		return nil
	}
	value := &wireValue{SnapshotID: uuid.NewString(), MeasuredAt: timestamp{now}, ReadAt: timestamp{now}, Data: data}
	if _, err := decodeWorkloadProfile(value, query.ProfileID); err != nil {
		return nil
	}
	return value
}
