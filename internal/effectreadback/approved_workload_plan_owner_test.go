// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestApprovedPlanValueUsesDatabaseClockAndStableSnapshot(t *testing.T) {
	query, target := workloadPlanTestQuery(t)
	selection := WorkloadProfileQuery{InstallationID: "test-installation", Scope: query.Scope, Target: target,
		ComponentID: query.ComponentID, ProfileID: query.ProfileID}
	data, err := json.Marshal(profileOwnerTestPlan(selection.ProfileID))
	if err != nil {
		t.Fatal(err)
	}
	// The database can be slightly ahead of the HTTP process. Both observations
	// in the plan response use the same authoritative database clock.
	approvedAt := time.Now().UTC().Add(2 * time.Second)
	plan := ApprovedWorkloadPlan{Selection: selection, Data: data, ApprovedAt: approvedAt, ReadAt: approvedAt.Add(time.Millisecond)}
	first := approvedPlanValue(plan, selection)
	if first == nil || !first.MeasuredAt.Equal(approvedAt) || !first.ReadAt.Equal(plan.ReadAt) {
		t.Fatalf("lost authoritative times: %+v", first)
	}
	plan.ReadAt = plan.ReadAt.Add(time.Millisecond)
	second := approvedPlanValue(plan, selection)
	if second == nil || second.SnapshotID != first.SnapshotID || !second.MeasuredAt.Equal(first.MeasuredAt.Time) || !second.ReadAt.Equal(plan.ReadAt) {
		t.Fatalf("later read changed immutable approval: %+v", second)
	}
	plan.ReadAt = approvedAt.Add(-time.Millisecond)
	if got := approvedPlanValue(plan, selection); got != nil {
		t.Fatalf("read preceding approval returned an authoritative value: %+v", got)
	}
}

func TestStoredApprovalWithoutVaultVersionCannotAuthorizeLaunch(t *testing.T) {
	query, target := workloadPlanTestQuery(t)
	selection := WorkloadProfileQuery{InstallationID: "test-installation", Scope: query.Scope, Target: target,
		ComponentID: query.ComponentID, ProfileID: query.ProfileID}
	data := profileOwnerTestPlan(selection.ProfileID)
	data.Render[0].VaultKVVersion = 0
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	plan := ApprovedWorkloadPlan{Selection: selection, Data: raw, ApprovedAt: at, ReadAt: at}
	canonical, err := CanonicalStoredWorkloadPlan(plan)
	if err != nil || !bytes.Equal(canonical, raw) {
		t.Fatalf("changed stored approval bytes: %v", err)
	}
	if _, err := CanonicalApprovedWorkloadPlan(plan); err == nil {
		t.Fatal("approved an unpinned Vault read")
	}
	if value := approvedPlanValue(plan, selection); value != nil {
		t.Fatal("served a stored unpinned plan as a current approval")
	}
}
