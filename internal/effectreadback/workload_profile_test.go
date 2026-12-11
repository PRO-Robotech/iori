// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const statusProfileID = "profile-1"

func TestReadStatusEvidenceCorroboratesCurrentWorkloadProfile(t *testing.T) {
	tests := []struct {
		name string
		edit func(*wireResponse)
		want string
	}{
		{name: "exact profile", want: statusevidence.Confirmed},
		{name: "profiles have unordered bindings", want: statusevidence.Confirmed, edit: changeWorkloadProfile(func(data *workloadProfileData) {
			slices.Reverse(data.Bindings)
		})},
		{name: "different launch plan", want: statusevidence.MissingOrMismatch, edit: changeWorkloadProfile(func(data *workloadProfileData) {
			data.LaunchPlanDigest = payloadTestApply
		})},
		{name: "different cluster", want: statusevidence.MissingOrMismatch, edit: changeWorkloadProfile(func(data *workloadProfileData) {
			data.ClusterID = "cluster-2"
		})},
		{name: "different namespace UID", want: statusevidence.MissingOrMismatch, edit: changeWorkloadProfile(func(data *workloadProfileData) {
			data.NamespaceUID = "different-namespace"
		})},
		{name: "different binding version", want: statusevidence.MissingOrMismatch, edit: changeWorkloadProfile(func(data *workloadProfileData) {
			data.Bindings[0].Version = "9"
		})},
		{name: "authoritative missing", want: statusevidence.MissingOrMismatch, edit: func(reply *wireResponse) {
			reply.Results[0].Result, reply.Results[0].Value = statusevidence.MissingOrMismatch, nil
		}},
		{name: "unavailable", edit: func(reply *wireResponse) {
			reply.Results[0].Result, reply.Results[0].Value = statusevidence.Unavailable, nil
		}},
		{name: "omitted profile", edit: func(reply *wireResponse) { reply.Results = nil }},
		{name: "omitted confirmed value", edit: func(reply *wireResponse) { reply.Results[0].Value = nil }},
		{name: "foreign environment", edit: func(reply *wireResponse) { reply.Scope.Address.EnvironmentID = "ien-00000000000000002" }},
		{name: "foreign target", edit: func(reply *wireResponse) { reply.Results[0].Target.TargetID = "previous-workload" }},
		{name: "foreign profile ID", edit: changeWorkloadProfile(func(data *workloadProfileData) {
			data.ProfileID = "other-profile"
		})},
		{name: "missing required UID", edit: changeWorkloadProfile(func(data *workloadProfileData) {
			data.ServiceAccountUID = ""
		})},
		{name: "leaked render fields", edit: func(reply *wireResponse) {
			data := reply.Results[0].Value.Data
			reply.Results[0].Value.Data = append(data[:len(data)-1], []byte(`,"render":[]}`)...)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			bindings := testStatusProfileBindings()
			profileID := statusProfileID
			instances := []instanceData{
				testProfileInstance("pod-1", &profileID, bindings, 5, 9),
				testProfileInstance("pod-2", &profileID, bindings, 5, 9),
			}
			owner, request, calls := statusProfileFixture(t, instances, bindings, test.edit, false)
			result, err := owner.ReadStatusEvidence(t.Context(), request)
			if test.want == "" {
				if err == nil || result.Items != nil {
					t.Fatal("unavailable or malformed profile yielded accepted evidence")
				}
			} else {
				if err != nil || result.Scope != request.Scope || len(result.Items) != 1 || result.Items[0].Result != test.want {
					t.Fatalf("unexpected evidence outcome: %#v (%v)", result, err)
				}
				if test.want == statusevidence.Confirmed && len(result.Items[0].Instances) != 2 {
					t.Fatal("the confirmed batch lost an instance")
				}
				if test.want == statusevidence.MissingOrMismatch &&
					(result.Items[0].Instances != nil || result.Items[0].SnapshotID != "") {
					t.Fatal("contradictory profile left positive instance evidence")
				}
			}
			if len(calls) != 2 {
				t.Fatalf("want one instance and one profile packet, got %d calls", len(calls))
			}
			<-calls
			assertStatusProfilePacket(t, <-calls, request, []string{statusProfileID})
		})
	}
}

func TestReadStatusEvidenceProfileQueriesUseOnlyExactInstances(t *testing.T) {
	profileID, previous := statusProfileID, "previous-profile"
	withoutBindings := []bindingData{}
	withBindings := testStatusProfileBindings()
	notReady := testProfileInstance("pod-1", &profileID, withBindings, 5, 9)
	notReady.Ready = new(bool)
	for _, test := range []struct {
		name        string
		instances   []instanceData
		profileRead bool
	}{
		{"unbound without profile", []instanceData{testProfileInstance("pod-1", nil, withoutBindings, 5, 9)}, false},
		{"unbound with profile", []instanceData{testProfileInstance("pod-1", &profileID, withoutBindings, 5, 9)}, true},
		{"owner already disproved readiness", []instanceData{notReady}, false},
		{"old generation is historical", []instanceData{testProfileInstance("pod-1", &previous, withBindings, 4, 9)}, false},
		{"old revision is historical", []instanceData{testProfileInstance("pod-1", &previous, withBindings, 5, 8)}, false},
		{"mixed generations and revisions", []instanceData{
			testProfileInstance("pod-1", &previous, withBindings, 4, 9),
			testProfileInstance("pod-2", &previous, withBindings, 5, 8),
			testProfileInstance("pod-3", &profileID, withoutBindings, 5, 9),
		}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, request, calls := statusProfileFixture(t, test.instances, withoutBindings, nil, false)
			result, err := client.ReadStatusEvidence(t.Context(), request)
			if err != nil || len(result.Items) != 1 || result.Items[0].Result != statusevidence.Confirmed ||
				len(result.Items[0].Instances) != len(test.instances) {
				t.Fatalf("unexpected status evidence: %#v (%v)", result, err)
			}
			if len(calls) == 0 {
				t.Fatal("missing instance read")
			}
			<-calls
			if test.profileRead {
				if len(calls) != 1 {
					t.Fatal("expected a single independent profile read")
				}
				assertStatusProfilePacket(t, <-calls, request, []string{profileID})
			} else if len(calls) != 0 {
				t.Fatal("a historical instance or an unprofiled instance triggered a profile query")
			}
		})
	}
}

func TestReadStatusEvidenceKeepsHistoricalReportAfterProfileRetirement(t *testing.T) {
	profileID := statusProfileID
	bindings := testStatusProfileBindings()
	client, request, calls := statusProfileFixture(t, []instanceData{
		testProfileInstance("pod-1", &profileID, bindings, 5, 9),
	}, bindings, func(reply *wireResponse) {
		reply.Results[0].Result, reply.Results[0].Value = statusevidence.Unavailable, nil
	}, false)
	request.Historical = true
	result, err := client.ReadStatusEvidence(t.Context(), request)
	if err != nil || len(result.Items) != 1 || result.Items[0].Result != statusevidence.Confirmed ||
		len(calls) != 1 || (<-calls).Items[0].Kind != statusevidence.KindInstances {
		t.Fatalf("historical observation did not survive profile retirement: %#v (%v)", result, err)
	}
}

func TestReadStatusEvidenceSplitsOversizedProfileReplies(t *testing.T) {
	profileA, profileB := statusProfileID, "profile-2"
	bindings := testStatusProfileBindings()
	client, request, calls := statusProfileFixture(t, []instanceData{
		testProfileInstance("pod-1", &profileA, bindings, 5, 9),
		testProfileInstance("pod-2", &profileB, bindings, 5, 9),
	}, bindings, nil, true)
	result, err := client.ReadStatusEvidence(t.Context(), request)
	if err != nil || len(result.Items) != 1 || result.Items[0].Result != statusevidence.Confirmed || len(calls) != 4 {
		t.Fatalf("oversized profile response did not split: %#v (%v)", result, err)
	}
	<-calls
	batch, first, second := <-calls, <-calls, <-calls
	assertStatusProfilePacket(t, batch, request, []string{profileA, profileB})
	assertStatusProfilePacket(t, first, request, []string{profileA})
	assertStatusProfilePacket(t, second, request, []string{profileB})
	if batch.RequestID == first.RequestID || batch.RequestID == second.RequestID || first.RequestID == second.RequestID {
		t.Fatal("split profile reads reused a request ID")
	}
}

func TestReadStatusEvidenceRejectsDuplicateProfileRows(t *testing.T) {
	profileA, profileB := statusProfileID, "profile-2"
	bindings := testStatusProfileBindings()
	client, request, calls := statusProfileFixture(t, []instanceData{
		testProfileInstance("pod-1", &profileA, bindings, 5, 9),
		testProfileInstance("pod-2", &profileB, bindings, 5, 9),
	}, bindings, func(reply *wireResponse) { reply.Results[1] = reply.Results[0] }, false)
	result, err := client.ReadStatusEvidence(t.Context(), request)
	if err == nil || result.Items != nil || len(calls) != 2 {
		t.Fatal("duplicate profile result yielded evidence or another read")
	}
}

func TestReadStatusEvidenceRejectsReplayedProfileReply(t *testing.T) {
	profileID := statusProfileID
	bindings := testStatusProfileBindings()
	firstID := make(chan string, 1)
	client, request, calls := statusProfileFixture(t, []instanceData{
		testProfileInstance("pod-1", &profileID, bindings, 5, 9),
	}, bindings, func(reply *wireResponse) {
		select {
		case old := <-firstID:
			reply.RequestID = old
		default:
			firstID <- reply.RequestID
		}
	}, false)
	if result, err := client.ReadStatusEvidence(t.Context(), request); err != nil || len(result.Items) != 1 || result.Items[0].Result != statusevidence.Confirmed {
		t.Fatalf("first profile read did not confirm: %#v (%v)", result, err)
	}
	if result, err := client.ReadStatusEvidence(t.Context(), request); err == nil || result.Items != nil || len(calls) != 4 {
		t.Fatal("a reply with the first request ID confirmed a second read")
	}
}

func assertStatusProfilePacket(t *testing.T, packet wireRequest, request statusevidence.ReadRequest, profiles []string) {
	t.Helper()
	scope, err := newWireScope("installation", request.Scope)
	if err != nil || packet.Scope != scope || len(packet.Items) != len(profiles) || packet.RequestID == "" {
		t.Fatalf("wrong profile packet envelope: %#v", packet)
	}
	for i, item := range packet.Items {
		selector, ok := item.Selector.(map[string]any)
		if item.Kind != workloadProfileKind || item.Target != request.ProtectedTargets[1] || !ok ||
			len(selector) != 2 || selector["componentId"] != request.Items[0].ComponentID || selector["profileId"] != profiles[i] {
			t.Fatalf("wrong workload profile selector: %#v", item)
		}
	}
}

func statusProfileFixture(t *testing.T, instances []instanceData, bindings []bindingData, edit func(*wireResponse), split bool) (*Client, statusevidence.ReadRequest, chan wireRequest) {
	t.Helper()
	target := store.FenceTarget{Kind: "workloads", TargetID: "actual-workload"}
	previous := store.FenceTarget{Kind: "workloads", TargetID: "previous-workload"}
	targets := []store.FenceTarget{previous, target}
	now := time.Now().UTC()
	item := statusevidence.ReadItem{ID: "i1", Kind: statusevidence.KindInstances, ComponentID: "web", ObservedAt: now}
	for _, instance := range instances {
		item.InstanceIDs = append(item.InstanceIDs, instance.InstanceID)
	}
	request := statusevidence.ReadRequest{Scope: testReadScope(t, targets), ProtectedTargets: targets, Items: []statusevidence.ReadItem{item}}
	calls := make(chan wireRequest, 8)
	ca := newTransportTestCA(t)
	owner := ownerConfigForTest(t, ca, "actual", func(w http.ResponseWriter, req *http.Request) {
		packet := readTestPacket(t, req)
		calls <- packet
		if req.Header.Get("Authorization") != "" || req.TLS == nil || len(req.TLS.PeerCertificates) == 0 ||
			!ownerhttp.MatchesPeerURI(req.TLS.PeerCertificates[0], "spiffe://d6.test/reader/iori") || len(packet.Items) == 0 {
			t.Error("expected status read credential and nonempty read-back batch")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp := negativeResponse(packet)
		kind := packet.Items[0].Kind
		switch kind {
		case statusevidence.KindInstances:
			data, _ := json.Marshal(instancesData{ClusterID: "cluster-1", NamespaceUID: "ns-1", ResourceVersion: "10", Instances: instances})
			resp.Results[0].Result = statusevidence.Confirmed
			resp.Results[0].Value = testWorkloadProfileValue(now, data)
		case workloadProfileKind:
			if split && len(packet.Items) > 1 {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			for i, result := range resp.Results {
				selector, ok := packet.Items[len(packet.Items)-1-i].Selector.(map[string]any)
				profileID, hasID := selector["profileId"].(string)
				if !ok || !hasID {
					t.Error("profile selector didn't request an exact ID")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				profile := workloadProfileData{
					ProfileID: profileID, ClusterID: "cluster-1", NamespaceUID: "ns-1", ServiceAccountUID: "sa-1",
					VaultAuthMount: "auth/kubernetes", VaultRole: "workload-role", VaultAudience: "urn:iori:role:workload",
					ACLDigest: payloadTestImage, LaunchPlanDigest: payloadTestPlan, ProfileDigest: payloadTestRuntime,
					Bindings: bindings,
				}
				data, _ := json.Marshal(profile)
				result.Result, result.Value = statusevidence.Confirmed, testWorkloadProfileValue(now, data)
				resp.Results[i] = result
			}
			if edit != nil {
				edit(&resp)
			}
		default:
			t.Errorf("unexpected owner lookup kind %q", kind)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	otherOwner := ownerConfigForTest(t, ca, "previous", func(w http.ResponseWriter, _ *http.Request) {
		t.Error("the predecessor owner received a request for the current scope")
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	resolver := testTargetResolver(func(_ context.Context, got statusevidence.ReadRequest) ([]TargetSelection, error) {
		if got.Scope != request.Scope || len(got.Items) != 1 || got.Items[0].Kind != statusevidence.KindInstances {
			t.Error("profile follow-up altered the original placement request")
		}
		return []TargetSelection{{ItemID: item.ID, Target: target}}, nil
	})
	client, err := New(Config{InstallationID: "installation", Owners: []OwnerConfig{owner, otherOwner},
		Targets: []TargetBinding{{target, "actual"}, {previous, "previous"}}}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	return client, request, calls
}

func changeWorkloadProfile(edit func(*workloadProfileData)) func(*wireResponse) {
	return func(resp *wireResponse) {
		var data workloadProfileData
		value := resp.Results[0].Value
		_ = json.Unmarshal(value.Data, &data)
		edit(&data)
		value.Data, _ = json.Marshal(data)
	}
}

func testWorkloadProfileValue(now time.Time, data []byte) *wireValue {
	return &wireValue{
		SnapshotID: "snapshot-1", MeasuredAt: timestamp{now}, ReadAt: timestamp{now}, Data: data,
	}
}

func testStatusProfileBindings() []bindingData {
	return []bindingData{
		{Kind: "secret", ID: "ise-00000000000000001", Version: "2", Slot: "TOKEN"},
		{Kind: "database", ID: "db-1", Version: "v2", Slot: "DATABASE_URL"},
	}
}

func testProfileInstance(uid string, profileID *string, bindings []bindingData, generation, revision decimal) instanceData {
	variant := ""
	ready := true
	return instanceData{
		InstanceID: uid, PodUID: uid, PodResourceVersion: "10", WorkloadUID: "workload-uid", NodeUID: "node-uid",
		ContainerID: uid + "-container", RuntimeStateVersion: "10", Generation: generation, Revision: revision, Ready: &ready,
		ImageDigest: payloadTestImage, RuntimeImageDigest: payloadTestRuntime, Platform: platformData{"linux", "amd64", &variant},
		AppliedFingerprint: payloadTestApply, LaunchPlanDigest: payloadTestPlan, Bindings: bindings, ProfileID: profileID,
	}
}
