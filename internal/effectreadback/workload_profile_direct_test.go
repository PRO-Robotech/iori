// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
)

const directProfileFields = `"directDelivery":{"materialDigest":"` + payloadTestApply + `","subjectTokenAudience":"urn:kaname:exchange"}`
const federationAudienceFixture = "https://kaname.test/federation"
const federatedProfileFields = `"directDelivery":{"materialDigest":"` + payloadTestApply +
	`","subjectTokenAudience":"urn:kaname:exchange","federationTokenAudience":"` + federationAudienceFixture + `"}`
const legacyProfileAuthFields = `"vaultAuthMount":"auth/kubernetes","vaultRole":"workload-role",`

func TestWorkloadProfileOwnerProjectsDirectDelivery(t *testing.T) {
	selection, target := workloadPlanTestQuery(t)
	query := WorkloadProfileQuery{Scope: selection.Scope, Target: target, ComponentID: selection.ComponentID, ProfileID: selection.ProfileID}
	now := time.Now().UTC()
	input := profileOwnerTestPlan(query.ProfileID)
	expected := `{"profileId":"` + query.ProfileID + `","clusterId":"cluster-1","namespaceUid":"namespace-uid","serviceAccountUid":"sa-uid",` +
		legacyProfileAuthFields + `"vaultAudience":"urn:iori:staging","aclDigest":"` + payloadTestImage +
		`","launchPlanDigest":"` + payloadTestPlan + `","profileDigest":"` + payloadTestRuntime +
		`","bindings":[{"kind":"database","id":"provider","version":"v1","slot":"TOKEN"}]}`
	for _, test := range []struct {
		name, want string
		direct     bool
		federation string
	}{
		{name: "legacy JSON", want: expected},
		{name: "direct metadata only", direct: true,
			want: strings.TrimSuffix(strings.Replace(expected, legacyProfileAuthFields, "", 1), "}") + "," + directProfileFields + "}"},
		{name: "protected federation metadata", direct: true, federation: federationAudienceFixture,
			want: strings.TrimSuffix(strings.Replace(expected, legacyProfileAuthFields, "", 1), "}") + "," + federatedProfileFields + "}"},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := input
			if test.direct {
				data.VaultAuthMount, data.VaultRole = "", ""
				data.DirectDelivery = &DirectDeliveryPlan{
					ConfigMap: "private-config-map", MaterialDigest: payloadTestApply, SubjectTokenAudience: "urn:kaname:exchange",
					FederationTokenAudience: test.federation,
				}
			}
			raw, err := json.Marshal(data)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := decodeWorkloadPlan(testWorkloadProfileValue(now, raw), selection, target)
			if err != nil {
				t.Fatal(err)
			}
			value := profileOwnerValue(plan, query, now)
			if value == nil {
				t.Fatal("profile owner returned no value for the approved plan")
			}
			if got := string(value.Data); got != test.want {
				t.Fatalf("unexpected profile projection\ngot  %s\nwant %s", got, test.want)
			}
		})
	}
}

func TestReadStatusEvidenceCorroboratesDirectWorkloadProfile(t *testing.T) {
	for _, test := range []struct {
		name            string
		edit            [2]string
		foreignRevision bool
		emptyBindings   bool
		emptyInstance   bool
		want            string
	}{
		{name: "exact direct profile", want: statusevidence.Confirmed},
		{name: "exact federated profile", edit: [2]string{directProfileFields, federatedProfileFields}, want: statusevidence.Confirmed},
		{name: "shared profile and federation audience", edit: [2]string{directProfileFields,
			strings.Replace(federatedProfileFields, federationAudienceFixture, "urn:kaname:exchange", 1)}},
		{name: "shared Vault and federation audience", edit: [2]string{directProfileFields,
			strings.Replace(federatedProfileFields, federationAudienceFixture, "urn:iori:role:workload", 1)}},
		{name: "different launch plan", edit: [2]string{payloadTestPlan, payloadTestRuntime}, want: statusevidence.MissingOrMismatch},
		{name: "different binding version", edit: [2]string{`"version":"2"`, `"version":"3"`}, want: statusevidence.MissingOrMismatch},
		{name: "foreign scope revision", foreignRevision: true},
		{name: "foreign profile", edit: [2]string{`"profileId":"profile-1"`, `"profileId":"foreign-profile"`}},
		{name: "bound instance with empty profile", emptyBindings: true, want: statusevidence.MissingOrMismatch},
		{name: "instance and profile without bindings", emptyBindings: true, emptyInstance: true, want: statusevidence.Confirmed},
		{name: "Vault Kubernetes mount", edit: [2]string{`"directDelivery":`, `"vaultAuthMount":"auth/kubernetes","directDelivery":`}},
		{name: "Vault Kubernetes role", edit: [2]string{`"directDelivery":`, `"vaultRole":"workload-role","directDelivery":`}},
		{name: "missing Vault audience", edit: [2]string{`"vaultAudience":"urn:iori:role:workload",`, ""}},
		{name: "multi-value Vault audience", edit: [2]string{"urn:iori:role:workload", "urn:one urn:two"}},
		{name: "shared audience", edit: [2]string{"urn:kaname:exchange", "urn:iori:role:workload"}},
		{name: "multi-value subject audience", edit: [2]string{"urn:kaname:exchange", "urn:one urn:two"}},
		{name: "empty subject audience", edit: [2]string{"urn:kaname:exchange", ""}},
		{name: "malformed material digest", edit: [2]string{payloadTestApply, "sha256:ffff"}},
		{name: "unknown direct field", edit: [2]string{`"directDelivery":{`, `"directDelivery":{"configMap":"private-config-map",`}},
		{name: "repeated direct field", edit: [2]string{`"directDelivery":{`, `"directDelivery":{"subjectTokenAudience":"urn:other",`}},
		{name: "missing direct metadata", edit: [2]string{"," + directProfileFields, ""}},
		{name: "null direct metadata", edit: [2]string{directProfileFields, `"directDelivery":null`}},
	} {
		t.Run(test.name, func(t *testing.T) {
			bindings := testStatusProfileBindings()
			if test.emptyInstance {
				bindings = []bindingData{}
			}
			profileID := statusProfileID
			instances := []instanceData{testProfileInstance("pod-1", &profileID, bindings, 5, 9)}
			profileBindings := bindings
			if test.emptyBindings {
				profileBindings = []bindingData{}
			}
			client, request, calls := statusProfileFixture(t, instances, profileBindings, func(reply *wireResponse) {
				value := reply.Results[0].Value
				raw := strings.Replace(string(value.Data), legacyProfileAuthFields, "", 1)
				raw = strings.TrimSuffix(raw, "}") + "," + directProfileFields + "}"
				if test.foreignRevision {
					reply.Scope.SpecRevision--
				}
				if test.edit[0] != "" {
					if !strings.Contains(raw, test.edit[0]) {
						t.Errorf("fixture does not contain %q", test.edit[0])
					}
					raw = strings.Replace(raw, test.edit[0], test.edit[1], 1)
				}
				value.Data = json.RawMessage(raw)
			}, false)
			result, err := client.ReadStatusEvidence(t.Context(), request)
			switch {
			case test.want == "":
				if err == nil || result.Items != nil {
					t.Fatal("malformed direct profile yielded accepted evidence")
				}
			case err != nil || result.Scope != request.Scope || len(result.Items) != 1 || result.Items[0].Result != test.want:
				t.Fatalf("unexpected evidence outcome: %#v (%v)", result, err)
			case test.want == statusevidence.MissingOrMismatch && len(result.Items[0].Instances) != 0:
				t.Fatal("mismatched direct profile retained positive evidence")
			}
			if len(calls) != 2 {
				t.Fatalf("want one instance and one profile packet, got %d calls", len(calls))
			}
			<-calls
			assertStatusProfilePacket(t, <-calls, request, []string{statusProfileID})
		})
	}
}
