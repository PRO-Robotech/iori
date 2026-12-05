// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"encoding/json"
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

// WorkloadProfileVerifier compares a sealed plan to the platform's current
// native identity and Vault metadata. It returns false only on a proven
// mismatch. The upstream owner remains responsible for plan issuance and fence.
type WorkloadProfileVerifier func(context.Context, *WorkloadPlan) (bool, error)

type workloadProfileReader struct {
	upstream *WorkloadPlanClient
	verify   WorkloadProfileVerifier
}

// NewWorkloadProfileReader pins a separate read-only credential for the
// platform plan and fence owner. Neither lookup authorizes a write.
func NewWorkloadProfileReader(config WorkloadPlanConfig, verify WorkloadProfileVerifier) (WorkloadProfileReader, error) {
	if verify == nil {
		return nil, errOwnerConfig
	}
	upstream, err := NewWorkloadPlanClient(config)
	if err != nil {
		return nil, err
	}
	return &workloadProfileReader{upstream: upstream, verify: verify}, nil
}

func (r *workloadProfileReader) ReadWorkloadProfile(ctx context.Context, query WorkloadProfileQuery) (*WorkloadPlan, error) {
	if query.InstallationID != r.upstream.installation || query.Target != r.upstream.target ||
		!componentIDPattern.MatchString(query.ComponentID) || !wireIDPattern.MatchString(query.ProfileID) {
		return nil, errUnresolvedTarget
	}
	scope, err := newWireScope(query.InstallationID, query.Scope)
	if err != nil {
		return nil, err
	}
	before, err := r.upstream.readProfileFence(ctx, scope)
	if err != nil {
		return nil, err
	}
	plan, err := r.upstream.readPlan(ctx, scope, WorkloadPlanQuery{Scope: query.Scope, ComponentID: query.ComponentID, ProfileID: query.ProfileID})
	if err != nil {
		return nil, err
	}
	if plan != nil {
		matches, err := r.verify(ctx, plan)
		if err != nil {
			return nil, err
		}
		if !matches {
			plan = nil
		}
	}
	after, err := r.upstream.readProfileFence(ctx, scope)
	if err != nil || before != after || ctx.Err() != nil {
		return nil, errOwnerUnavailable
	}
	return plan, nil
}

type profileFenceData struct {
	InstalledFence  fenceData `json:"installedFence"`
	State           string    `json:"state"`
	InventoryDigest string    `json:"inventoryDigest"`
	UnresolvedCount *int      `json:"unresolvedCount"`
}

func (c *WorkloadPlanClient) readProfileFence(ctx context.Context, scope wireScope) (string, error) {
	const clockTolerance = 5 * time.Second
	started := time.Now().UTC()
	result, err := c.readItem(ctx, scope, "fence", struct{}{})
	if err != nil {
		return "", err
	}
	value := result.Value
	if result.Result != statusevidence.Confirmed || value == nil || !wireIDPattern.MatchString(value.SnapshotID) ||
		value.MeasuredAt.IsZero() || value.ReadAt.Before(value.MeasuredAt.Time) || value.ValidFrom != nil || value.ValidThrough != nil ||
		value.ReadAt.Before(started.Add(-clockTolerance)) || value.ReadAt.After(time.Now().UTC().Add(clockTolerance)) {
		return "", errOwnerUnavailable
	}
	var data profileFenceData
	if decodeObject(value.Data, &data) != nil || data.State != "open" || data.UnresolvedCount == nil || *data.UnresolvedCount != 0 ||
		data.InstalledFence.Generation != scope.AssignmentGeneration || data.InstalledFence.Revision == nil ||
		*data.InstalledFence.Revision != scope.SpecRevision ||
		!wireDigestPattern.MatchString(data.InventoryDigest) {
		return "", errOwnerUnavailable
	}
	return data.InventoryDigest, nil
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
	data, err := json.Marshal(workloadProfileData{
		ProfileID: plan.ProfileID, ClusterID: plan.ClusterID, NamespaceUID: plan.NamespaceUID, ServiceAccountUID: plan.ServiceAccountUID,
		VaultAuthMount: plan.VaultAuthMount, VaultRole: plan.VaultRole, VaultAudience: plan.VaultAudience,
		ACLDigest: plan.ACLDigest, LaunchPlanDigest: plan.LaunchPlanDigest, ProfileDigest: plan.ProfileDigest, Bindings: bindings,
	})
	if err != nil {
		return nil
	}
	value := &wireValue{SnapshotID: uuid.NewString(), MeasuredAt: timestamp{now}, ReadAt: timestamp{now}, Data: data}
	if _, err := decodeWorkloadProfile(value, query.ProfileID); err != nil {
		return nil
	}
	return value
}
