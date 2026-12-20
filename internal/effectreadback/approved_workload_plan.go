// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

// DecodeProtectedJobProfile decodes the same exact delivery material as a
// workload plan, with identity supplied by the independently read Job scope.
func DecodeProtectedJobProfile(raw []byte, scope statusevidence.Scope, target store.FenceTarget, component string) (*WorkloadPlan, error) {
	data, bindings, err := decodeWorkloadPlanData(raw, "", true)
	if err != nil || data.DirectDelivery == nil || data.DirectDelivery.FederationTokenAudience == "" || target.Kind != "jobs" {
		return nil, errMalformedEvidence
	}
	plan := data.workloadPlan(scope, target, component, bindings)
	files, ok := plan.DeliveryBindings()
	if !ok || !data.DirectDelivery.JobMigration.MatchesBindings(files) {
		return nil, errMalformedEvidence
	}
	return plan, nil
}

// EncodeProtectedJobProfile encodes the private delivery data in the
// approved plan wire format. The durable record binds the exact Job run.
func EncodeProtectedJobProfile(installation string, plan WorkloadPlan) (json.RawMessage, error) {
	if err := ValidateProtectedJobProfileSelection(WorkloadProfileQuery{InstallationID: installation, Scope: plan.Scope,
		Target: plan.Target, ComponentID: plan.ComponentID, ProfileID: plan.ProfileID}); err != nil {
		return nil, errMalformedEvidence
	}
	raw, err := encodeWorkloadPlanData(plan)
	if err != nil {
		return nil, err
	}
	if _, err := DecodeProtectedJobProfile(raw, plan.Scope, plan.Target, plan.ComponentID); err != nil || !pinnedWorkloadRender(plan.Render) {
		return nil, errMalformedEvidence
	}
	return raw, nil
}

// ValidateProtectedJobProfileSelection checks a Job profile's immutable
// coordinates before any profile publication or applied ACL lookup.
func ValidateProtectedJobProfileSelection(query WorkloadProfileQuery) error {
	if _, err := newWireScope(query.InstallationID, query.Scope); err != nil || !wireIDPattern.MatchString(query.InstallationID) ||
		query.Target.Kind != "jobs" || !referencePattern.MatchString(query.Target.TargetID) ||
		!componentIDPattern.MatchString(query.ComponentID) || (query.ProfileID != "" && !wireIDPattern.MatchString(query.ProfileID)) {
		return errMalformedEvidence
	}
	return nil
}

// ApprovedWorkloadPlan is an immutable plan and the approval time assigned by
// its durable store. Data uses the closed workload_plan value schema.
type ApprovedWorkloadPlan struct {
	Selection  WorkloadProfileQuery
	Data       json.RawMessage
	ApprovedAt time.Time
	ReadAt     time.Time
}

// ErrWorkloadPlanConflict means a different plan already occupies the exact
// scope and component. Retry can only recover the identical approval.
var ErrWorkloadPlanConflict = errors.New("approved workload plan conflicts with the saved scope")

type ApprovedWorkloadPlanReader interface {
	FindApprovedWorkloadPlan(context.Context, WorkloadProfileQuery) (*ApprovedWorkloadPlan, error)
}

type ApprovedWorkloadPlanStore interface {
	ApprovedWorkloadPlanReader
	PutApprovedWorkloadPlan(context.Context, ApprovedWorkloadPlan) (ApprovedWorkloadPlan, error)
}

// ValidateWorkloadPlanSelection accepts an optional profile ID for a lookup.
func ValidateWorkloadPlanSelection(query WorkloadProfileQuery) error {
	if validateWorkloadPlanScope(query) != nil || !componentIDPattern.MatchString(query.ComponentID) ||
		(query.ProfileID != "" && !wireIDPattern.MatchString(query.ProfileID)) {
		return errMalformedEvidence
	}
	return nil
}

func validateWorkloadPlanScope(query WorkloadProfileQuery) error {
	if _, err := newWireScope(query.InstallationID, query.Scope); err != nil || !wireIDPattern.MatchString(query.InstallationID) ||
		query.Target.Kind != "workloads" || !referencePattern.MatchString(query.Target.TargetID) {
		return errMalformedEvidence
	}
	return nil
}

// NewWorkloadPlanApproval encodes a local plan for the same approval and readback
// contract as the HTTP publisher. The store supplies both receipt timestamps.
func NewWorkloadPlanApproval(installation string, plan WorkloadPlan) (ApprovedWorkloadPlan, error) {
	raw, err := encodeWorkloadPlanData(plan)
	if err != nil {
		return ApprovedWorkloadPlan{}, errMalformedEvidence
	}
	record := ApprovedWorkloadPlan{
		Selection: WorkloadProfileQuery{InstallationID: installation, Scope: plan.Scope, Target: plan.Target,
			ComponentID: plan.ComponentID, ProfileID: plan.ProfileID},
		Data: raw,
	}
	record.Data, err = CanonicalApprovedWorkloadPlan(record)
	if err != nil {
		return ApprovedWorkloadPlan{}, err
	}
	return record, nil
}

func encodeWorkloadPlanData(plan WorkloadPlan) ([]byte, error) {
	if plan.Bindings == nil || plan.Render == nil {
		return nil, errMalformedEvidence
	}
	bindings := make([]bindingData, len(plan.Bindings))
	for i, binding := range plan.Bindings {
		bindings[i] = bindingData{Kind: binding.Kind, ID: binding.ID, Version: binding.Version, Slot: binding.Slot}
	}
	return json.Marshal(workloadPlanData{
		ProfileID: plan.ProfileID, ClusterID: plan.ClusterID, NamespaceUID: plan.NamespaceUID, ServiceAccountUID: plan.ServiceAccountUID,
		VaultAuthMount: plan.VaultAuthMount, VaultRole: plan.VaultRole, VaultAudience: plan.VaultAudience,
		ACLDigest: plan.ACLDigest, LaunchPlanDigest: plan.LaunchPlanDigest, ProfileDigest: plan.ProfileDigest,
		Bindings: bindings, Render: plan.Render, DirectDelivery: plan.DirectDelivery, JobMigrationApproval: plan.JobMigrationApproval,
	})
}

// CanonicalApprovedWorkloadPlan compares plans by their exact logical data.
// The binding and render arrays are sets keyed by slot. The store's timestamp
// is separate from the caller's immutable publication intent.
func CanonicalApprovedWorkloadPlan(record ApprovedWorkloadPlan) ([]byte, error) {
	return canonicalWorkloadPlan(record, true)
}

// CanonicalStoredWorkloadPlan preserves the canonical bytes of older approvals.
// A plan without pinned storage cannot authorize a new launch or current readiness.
func CanonicalStoredWorkloadPlan(record ApprovedWorkloadPlan) ([]byte, error) {
	return canonicalWorkloadPlan(record, false)
}

func canonicalWorkloadPlan(record ApprovedWorkloadPlan, requirePinnedRender bool) ([]byte, error) {
	if err := ValidateWorkloadPlanSelection(record.Selection); err != nil || record.Selection.ProfileID == "" ||
		len(record.Data) == 0 || len(record.Data) > maxOwnerBodyBytes {
		return nil, errMalformedEvidence
	}
	data, _, err := decodeWorkloadPlanData(record.Data, record.Selection.ProfileID, requirePinnedRender)
	if err != nil || requirePinnedRender && !pinnedWorkloadRender(data.Render) ||
		(data.DirectDelivery != nil && !data.DirectDelivery.JobMigration.IsZero()) {
		return nil, errMalformedEvidence
	}
	slices.SortFunc(data.Bindings, func(left, right bindingData) int { return cmp.Compare(left.Slot, right.Slot) })
	slices.SortFunc(data.Render, func(left, right WorkloadRenderBinding) int { return cmp.Compare(left.Slot, right.Slot) })
	return json.Marshal(data)
}
