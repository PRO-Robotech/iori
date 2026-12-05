// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
)

func TestWorkloadProfileReaderBracketsNativeVerificationWithFreshFence(t *testing.T) {
	for _, tc := range []struct {
		name      string
		first     func(*profileFenceData, *wireValue)
		last      func(*profileFenceData, *wireValue)
		edit      func(*wireResponse, *workloadPlanData)
		verify    func() (bool, error)
		wantCalls int32
		wantPlan  bool
		wantError bool
	}{
		{name: "exact open scope", wantCalls: 3, wantPlan: true},
		{name: "scope unavailable", first: func(f *profileFenceData, _ *wireValue) { f.State = "closed" }, wantCalls: 1, wantError: true},
		{name: "unknown unresolved count", first: func(f *profileFenceData, _ *wireValue) { f.UnresolvedCount = nil }, wantCalls: 1, wantError: true},
		{name: "cached open fence", first: func(_ *profileFenceData, v *wireValue) { v.ReadAt = v.MeasuredAt }, wantCalls: 1, wantError: true},
		{name: "future fence read", first: func(_ *profileFenceData, v *wireValue) { v.ReadAt.Time = v.ReadAt.Add(time.Minute) }, wantCalls: 1, wantError: true},
		{name: "closed during native reads", last: func(f *profileFenceData, _ *wireValue) { f.State = "closed" }, wantCalls: 3, wantError: true},
		{name: "changed inventory", last: func(f *profileFenceData, _ *wireValue) { f.InventoryDigest = payloadTestImage }, wantCalls: 3, wantError: true},
		{name: "foreign profile", edit: func(_ *wireResponse, p *workloadPlanData) { p.ProfileID = "foreign" }, wantCalls: 2, wantError: true},
		{name: "foreign scope", edit: func(r *wireResponse, _ *workloadPlanData) { r.Scope.Address.ProjectID = "elsewhere" }, wantCalls: 2, wantError: true},
		{name: "authoritative missing", edit: func(r *wireResponse, _ *workloadPlanData) {
			r.Results[0].Result, r.Results[0].Value = statusevidence.MissingOrMismatch, nil
		}, wantCalls: 3},
		{name: "native mismatch", verify: func() (bool, error) { return false, nil }, wantCalls: 3},
		{name: "native unavailable", verify: func() (bool, error) { return false, errors.New("native unavailable") }, wantCalls: 2, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const installation = "test-installation"
			const inspector = "spiffe://d6.test/reader/workload-profile-plan"
			ca := newTransportTestCA(t)
			query, target := workloadPlanTestQuery(t)
			scope, err := newWireScope(installation, query.Scope)
			if err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			requests := make(chan string, 4)
			owner := ownerConfigForTest(t, ca, "upstream-plan", func(w http.ResponseWriter, req *http.Request) {
				packet := readTestPacket(t, req)
				n := calls.Add(1)
				if packet.Scope != scope || len(packet.Items) != 1 || !ownerhttp.MatchesPeerURI(req.TLS.PeerCertificates[0], inspector) {
					t.Error("unexpected scope, batch, or plan reader identity")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				requests <- packet.RequestID
				item := packet.Items[0]
				selector, ok := item.Selector.(map[string]any)
				if item.Target != target || !ok {
					t.Error("unexpected pinned target or selector")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				now := time.Now().UTC()
				value := &wireValue{SnapshotID: "measured-" + item.Kind, MeasuredAt: timestamp{now.Add(-time.Minute)}, ReadAt: timestamp{now}}
				reply := negativeResponse(packet)
				reply.Results[0].Result, reply.Results[0].Value = statusevidence.Confirmed, value
				var data any
				if n == 2 {
					if item.Kind != workloadPlanKind || len(selector) != 2 || selector["componentId"] != query.ComponentID || selector["profileId"] != query.ProfileID {
						t.Error("unexpected or unpinned plan selector")
					}
					plan := profileOwnerTestPlan(query.ProfileID)
					if tc.edit != nil {
						tc.edit(&reply, &plan)
					}
					data = plan
				} else {
					if item.Kind != "fence" || len(selector) != 0 {
						t.Error("expected the exact fence before and after the plan")
					}
					revision, unresolved := scope.SpecRevision, 0
					fence := profileFenceData{InstalledFence: fenceData{Generation: scope.AssignmentGeneration, Revision: &revision},
						State: "open", InventoryDigest: payloadTestPlan, UnresolvedCount: &unresolved}
					if n == 1 && tc.first != nil {
						tc.first(&fence, value)
					}
					if n == 3 && tc.last != nil {
						tc.last(&fence, value)
					}
					data = fence
				}
				value.Data, _ = json.Marshal(data)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(reply)
			})
			reader, err := NewWorkloadProfileReader(WorkloadPlanConfig{InstallationID: installation, Target: target,
				Owner: ownerhttp.Config{Origin: owner.Origin, PeerURI: owner.PeerURI, RootCAs: owner.RootCAs,
					ClientCertificate: ca.issue(t, x509.ExtKeyUsageClientAuth, "", inspector)}},
				func(_ context.Context, plan *WorkloadPlan) (bool, error) {
					if calls.Load() != 2 || plan.Scope != query.Scope || len(plan.Render) != 1 {
						t.Fatalf("native verification received an unbracketed plan: %+v", plan)
					}
					if tc.verify != nil {
						return tc.verify()
					}
					return true, nil
				})
			if err != nil {
				t.Fatal(err)
			}
			plan, err := reader.ReadWorkloadProfile(t.Context(), WorkloadProfileQuery{InstallationID: installation,
				Scope: query.Scope, Target: target, ComponentID: query.ComponentID, ProfileID: query.ProfileID})
			if (err != nil) != tc.wantError || (plan != nil) != tc.wantPlan || calls.Load() != tc.wantCalls {
				t.Fatalf("plan=%v, error=%v, calls=%d want=%d", plan != nil, err, calls.Load(), tc.wantCalls)
			}
			ids := make(map[string]bool)
			for len(requests) > 0 {
				id := <-requests
				if !wireIDPattern.MatchString(id) || ids[id] {
					t.Fatal("fence and plan reads must use distinct request identities")
				}
				ids[id] = true
			}
		})
	}
}

type testWorkloadProfileReader func(context.Context, WorkloadProfileQuery) (*WorkloadPlan, error)

func (f testWorkloadProfileReader) ReadWorkloadProfile(ctx context.Context, q WorkloadProfileQuery) (*WorkloadPlan, error) {
	return f(ctx, q)
}

func TestWorkloadOwnerProjectsProfileWithoutRenderAndPreservesBatchOrdering(t *testing.T) {
	point := time.Now().Add(-time.Second).UTC()
	packet := workloadTestRequest(point)
	instance := packet.Items[0]
	profile := wireItem{ItemID: "profile-a", Target: instance.Target, Kind: workloadProfileKind,
		Selector: workloadProfileSelector{ComponentID: "web", ProfileID: "profile-1"}}
	duplicate, unknown := profile, profile
	duplicate.ItemID = "duplicate-profile"
	unknown.ItemID, unknown.Target.TargetID = "unconfigured-profile", "cluster-west"
	packet.Items = []wireItem{profile, instance, duplicate, unknown}

	config := workloadTestConfig()
	var calls atomic.Int32
	config.Profiles = map[string]WorkloadProfileReader{profile.Target.TargetID: testWorkloadProfileReader(func(_ context.Context, q WorkloadProfileQuery) (*WorkloadPlan, error) {
		calls.Add(1)
		data, _ := json.Marshal(profileOwnerTestPlan(q.ProfileID))
		return decodeWorkloadPlan(&wireValue{SnapshotID: "plan-1", MeasuredAt: timestamp{point}, ReadAt: timestamp{point}, Data: data},
			WorkloadPlanQuery{Scope: q.Scope, ComponentID: q.ComponentID, ProfileID: q.ProfileID}, q.Target)
	})}
	owner, err := NewWorkloadOwner(config, workloadReaderFunc(func(_ context.Context, q WorkloadSnapshotQuery) (WorkloadSnapshot, bool, error) {
		return workloadTestSnapshot(t, q), true, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	ca := newTransportTestCA(t)
	call := func(input wireRequest, peer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, workloadTestPath, bytes.NewReader(workloadTestBody(t, input)))
		req.Header.Set("Content-Type", "application/json")
		req.TLS = workloadTestVerifiedPeer(t, ca, peer)
		response := httptest.NewRecorder()
		owner.ServeHTTP(response, req)
		return response
	}
	response := call(packet, workloadTestCaller)
	var reply wireResponse
	if response.Code != http.StatusOK || calls.Load() != 1 || decodeObject(response.Body.Bytes(), &reply) != nil || len(reply.Results) != 4 {
		t.Fatalf("mixed read status=%d, calls=%d, reply=%s", response.Code, calls.Load(), response.Body)
	}
	for i, result := range reply.Results {
		want := packet.Items[i]
		if result.ItemID != want.ItemID || result.Kind != want.Kind || result.Target != want.Target {
			t.Fatal("results do not match request item order and scope")
		}
	}
	first, second, repeated, unknownResult := reply.Results[0], reply.Results[1], reply.Results[2], reply.Results[3]
	if first.Result != statusevidence.Confirmed || second.Result != statusevidence.Confirmed ||
		repeated.Result != statusevidence.Confirmed || first.Value.SnapshotID != repeated.Value.SnapshotID ||
		unknownResult.Result != statusevidence.Unavailable || unknownResult.Value != nil {
		t.Fatalf("unexpected batch results: %s", response.Body)
	}
	if _, err := decodeWorkloadProfile(first.Value, "profile-1"); err != nil || bytes.Contains(response.Body.Bytes(), []byte("internal-file")) ||
		bytes.Contains(response.Body.Bytes(), []byte("internal-path")) || bytes.Contains(response.Body.Bytes(), []byte("internal-key")) {
		t.Fatalf("profile reply is malformed or contains rendering data: %s", response.Body)
	}
	if denied := call(packet, "spiffe://fixture.iori/readback/other"); denied.Code != http.StatusForbidden || calls.Load() != 1 {
		t.Fatal("unapproved peer reached the profile owner")
	}
	packet.Scope.Address.ProjectID = "project-2"
	if denied := call(packet, workloadTestCaller); denied.Code != http.StatusForbidden || calls.Load() != 1 {
		t.Fatal("foreign project reached the profile owner")
	}
	packet.Scope.Address.ProjectID = "project-1"
	packet.Items = []wireItem{profile}
	packet.Items[0].Kind = workloadPlanKind
	if denied := call(packet, workloadTestCaller); denied.Code != http.StatusBadRequest || calls.Load() != 1 {
		t.Fatal("status credentials could read a rendering plan")
	}
}

func profileOwnerTestPlan(id string) workloadPlanData {
	return workloadPlanData{
		ProfileID: id, ClusterID: "cluster-1", NamespaceUID: "namespace-uid", ServiceAccountUID: "sa-uid",
		VaultAuthMount: "auth/kubernetes", VaultRole: "workload-role", VaultAudience: "urn:iori:staging",
		ACLDigest: payloadTestImage, LaunchPlanDigest: payloadTestPlan, ProfileDigest: payloadTestRuntime,
		Bindings: []bindingData{{Kind: "database", ID: "provider", Version: "v1", Slot: "TOKEN"}},
		Render: []WorkloadRenderBinding{{Slot: "TOKEN", EnvName: "TOKEN", VaultDataPath: "db/data/internal-path/v1",
			VaultKVVersion: 17, Key: "internal-key", FileName: "internal-file"}},
	}
}
