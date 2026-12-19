// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"encoding/json"
	"strings"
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
	raw := []byte(`{"profileId":"profile-1","clusterId":"cluster-1","namespaceUid":"namespace-uid","serviceAccountUid":"sa-uid",` +
		`"vaultAuthMount":"auth/kubernetes","vaultRole":"workload-role","vaultAudience":"urn:iori:staging",` +
		`"aclDigest":"` + payloadTestImage + `","launchPlanDigest":"` + payloadTestPlan + `","profileDigest":"` + payloadTestRuntime + `",` +
		`"bindings":[{"kind":"database","id":"provider","version":"v1","slot":"TOKEN"}],` +
		`"render":[{"slot":"TOKEN","envName":"TOKEN","vaultDataPath":"db/data/internal-path/v1","key":"internal-key","fileName":"internal-file"}]}`)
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

func TestApprovedDirectDeliveryPlanUsesCanonicalStorageAndReadback(t *testing.T) {
	query, target := workloadPlanTestQuery(t)
	selection := WorkloadProfileQuery{InstallationID: "test-installation", Scope: query.Scope, Target: target,
		ComponentID: query.ComponentID, ProfileID: query.ProfileID}
	data := profileOwnerTestPlan(selection.ProfileID)
	data.VaultAuthMount, data.VaultRole = "", ""
	data.DirectDelivery = &DirectDeliveryPlan{
		ConfigMap: "workload.delivery", MaterialDigest: testPlanDigest, SubjectTokenAudience: "urn:kaname:exchange",
	}
	data.Render[0].VaultKVVersion = 9223372036854775807
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	plan := ApprovedWorkloadPlan{Selection: selection, Data: raw, ApprovedAt: at, ReadAt: at}
	want := `"directDelivery":{"configMap":"workload.delivery","materialDigest":"` + testPlanDigest + `","subjectTokenAudience":"urn:kaname:exchange"}`
	canonical, err := CanonicalApprovedWorkloadPlan(plan)
	if err != nil || !bytes.Equal(canonical, raw) || !bytes.Contains(canonical, []byte(want)) ||
		!bytes.Contains(canonical, []byte(`"vaultKvVersion":"9223372036854775807"`)) {
		t.Fatalf("direct approval lost immutable plan fields: %v", err)
	}
	stored, err := CanonicalStoredWorkloadPlan(plan)
	if err != nil || !bytes.Equal(stored, canonical) {
		t.Fatalf("stored direct plan changed canonical bytes: %v", err)
	}
	first := approvedPlanValue(plan, selection)
	if first == nil || !bytes.Equal(first.Data, canonical) {
		t.Fatal("direct plan readback lost the canonical approval")
	}
	plan.Data = bytes.Replace(plan.Data, []byte("workload.delivery"), []byte("alternate.delivery"), 1)
	changed := approvedPlanValue(plan, selection)
	if changed == nil || changed.SnapshotID == first.SnapshotID {
		t.Fatal("changing direct delivery material did not change the immutable snapshot identity")
	}
}

func TestStoredDatabaseApprovalWithoutBindingDigestCannotAuthorizeLaunch(t *testing.T) {
	query, target := workloadPlanTestQuery(t)
	selection := WorkloadProfileQuery{InstallationID: "test-installation", Scope: query.Scope, Target: target,
		ComponentID: query.ComponentID, ProfileID: query.ProfileID}
	data := profileOwnerTestPlan(selection.ProfileID)
	data.VaultAuthMount, data.VaultRole = "", ""
	data.DirectDelivery = &DirectDeliveryPlan{
		ConfigMap: "workload.delivery", MaterialDigest: testPlanDigest, SubjectTokenAudience: "urn:kaname:exchange",
		FederationTokenAudience: "urn:kaname:federation",
	}
	data.Render[0].DatabaseBindingDigest = ""
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	record := ApprovedWorkloadPlan{Selection: selection, Data: raw, ApprovedAt: at, ReadAt: at}
	stored, err := CanonicalStoredWorkloadPlan(record)
	if err != nil || !bytes.Equal(stored, raw) {
		t.Fatalf("lost older stored approval: %v", err)
	}
	if _, err := CanonicalApprovedWorkloadPlan(record); err == nil {
		t.Fatal("accepted an approval without a pinned database binding")
	}
	if value := approvedPlanValue(record, selection); value != nil {
		t.Fatal("served an approval without a pinned database binding")
	}
}

func TestApprovedDirectDeliveryPlanWithExplicitlyEmptyBindingsAndRender(t *testing.T) {
	query, target := workloadPlanTestQuery(t)
	selection := WorkloadProfileQuery{InstallationID: "test-installation", Scope: query.Scope, Target: target,
		ComponentID: query.ComponentID, ProfileID: query.ProfileID}
	data := profileOwnerTestPlan(selection.ProfileID)
	data.VaultAuthMount, data.VaultRole = "", ""
	data.DirectDelivery = &DirectDeliveryPlan{
		ConfigMap: "workload.delivery", MaterialDigest: testPlanDigest, SubjectTokenAudience: "urn:kaname:exchange",
	}
	data.Bindings, data.Render = []bindingData{}, []WorkloadRenderBinding{}
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	record := ApprovedWorkloadPlan{Selection: selection, Data: raw}
	approved, err := CanonicalApprovedWorkloadPlan(record)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := CanonicalStoredWorkloadPlan(record)
	if err != nil || !bytes.Equal(approved, stored) || !bytes.Contains(stored, []byte(`"bindings":[]`)) ||
		!bytes.Contains(stored, []byte(`"render":[]`)) {
		t.Fatalf("explicitly empty lists did not survive approval and storage: %v", err)
	}
}

func TestApprovedDirectDeliveryPlanRejectsMalformedOrMixedData(t *testing.T) {
	query, target := workloadPlanTestQuery(t)
	selection := WorkloadProfileQuery{InstallationID: "test-installation", Scope: query.Scope, Target: target,
		ComponentID: query.ComponentID, ProfileID: query.ProfileID}
	tests := []struct {
		name    string
		edit    func(*workloadPlanData)
		replace [2]string
	}{
		{name: "legacy role", edit: func(data *workloadPlanData) { data.VaultRole = "workload-role" }},
		{name: "legacy auth mount", edit: func(data *workloadPlanData) { data.VaultAuthMount = "auth/kubernetes" }},
		{name: "missing Vault audience", edit: func(data *workloadPlanData) { data.VaultAudience = "" }},
		{name: "shared audience", edit: func(data *workloadPlanData) { data.DirectDelivery.SubjectTokenAudience = data.VaultAudience }},
		{name: "missing subject audience", edit: func(data *workloadPlanData) { data.DirectDelivery.SubjectTokenAudience = "" }},
		{name: "federation audience reuses profile audience", edit: func(data *workloadPlanData) {
			data.DirectDelivery.FederationTokenAudience = data.DirectDelivery.SubjectTokenAudience
		}},
		{name: "federation audience reuses Vault audience", edit: func(data *workloadPlanData) {
			data.DirectDelivery.FederationTokenAudience = data.VaultAudience
		}},
		{name: "invalid federation audience", edit: func(data *workloadPlanData) {
			data.DirectDelivery.FederationTokenAudience = "urn:first urn:second"
		}},
		{name: "multiple audience tokens", edit: func(data *workloadPlanData) { data.DirectDelivery.SubjectTokenAudience = "urn:first urn:second" }},
		{name: "subject audience array", replace: [2]string{`"urn:kaname:exchange"`, `["urn:kaname:exchange"]`}},
		{name: "uppercase ConfigMap name", edit: func(data *workloadPlanData) { data.DirectDelivery.ConfigMap = "Delivery" }},
		{name: "invalid ConfigMap segment", edit: func(data *workloadPlanData) { data.DirectDelivery.ConfigMap = "workload.-delivery" }},
		{name: "invalid ConfigMap length", edit: func(data *workloadPlanData) { data.DirectDelivery.ConfigMap = strings.Repeat("a", 254) }},
		{name: "noncanonical digest", edit: func(data *workloadPlanData) { data.DirectDelivery.MaterialDigest = "sha256:" + strings.Repeat("A", 64) }},
		{name: "null bindings and render", edit: func(data *workloadPlanData) { data.Bindings, data.Render = nil, nil }},
		{name: "empty bindings with a render entry", edit: func(data *workloadPlanData) { data.Bindings = []bindingData{} }},
		{name: "unpinned binding", edit: func(data *workloadPlanData) { data.Render[0].VaultKVVersion = 0 }},
		{name: "empty database binding digest", replace: [2]string{`"databaseBindingDigest":"` + payloadTestImage + `"`, `"databaseBindingDigest":""`}},
		{name: "null database binding digest", replace: [2]string{`"databaseBindingDigest":"` + payloadTestImage + `"`, `"databaseBindingDigest":null`}},
		{name: "wrong case database binding digest", replace: [2]string{`"databaseBindingDigest"`, `"DatabaseBindingDigest"`}},
		{name: "repeated database binding digest", replace: [2]string{`"databaseBindingDigest":`, `"databaseBindingDigest":"` + payloadTestImage + `","databaseBindingDigest":`}},
		{name: "unexpected direct field", replace: [2]string{`"directDelivery":{`, `"directDelivery":{"other":true,`}},
		{name: "repeated direct field", replace: [2]string{`"directDelivery":{`, `"directDelivery":{"configMap":"alternate.delivery",`}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data := profileOwnerTestPlan(selection.ProfileID)
			data.VaultAuthMount, data.VaultRole = "", ""
			data.DirectDelivery = &DirectDeliveryPlan{
				ConfigMap: "workload.delivery", MaterialDigest: testPlanDigest, SubjectTokenAudience: "urn:kaname:exchange",
			}
			if test.edit != nil {
				test.edit(&data)
			}
			raw, err := json.Marshal(data)
			if err != nil {
				t.Fatal(err)
			}
			if test.replace[0] != "" {
				raw = bytes.Replace(raw, []byte(test.replace[0]), []byte(test.replace[1]), 1)
			}
			plan := ApprovedWorkloadPlan{Selection: selection, Data: raw}
			if _, err := CanonicalApprovedWorkloadPlan(plan); err == nil {
				t.Fatal("accepted malformed direct plan for approval")
			}
			if _, err := CanonicalStoredWorkloadPlan(plan); err == nil {
				t.Fatal("accepted malformed direct plan as stored")
			}
		})
	}
}
