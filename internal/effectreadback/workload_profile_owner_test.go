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

func TestWorkloadProfileReaderOptInUsesOrderedProfileBatch(t *testing.T) {
	const installation = "test-installation"
	const inspector = "spiffe://d6.test/reader/workload-profile-plan"
	query, target := workloadPlanTestQuery(t)
	scope, err := newWireScope(installation, query.Scope)
	if err != nil {
		t.Fatal(err)
	}
	ca := newTransportTestCA(t)
	credential := ca.issue(t, x509.ExtKeyUsageClientAuth, "", inspector)
	profileQuery := WorkloadProfileQuery{InstallationID: installation, Scope: query.Scope,
		Target: target, ComponentID: query.ComponentID, ProfileID: query.ProfileID}
	for _, tc := range []struct {
		name           string
		current        bool
		proposal       bool
		expected       string
		unfederated    bool
		materialDiff   bool
		editBatch      func(*wireResponse)
		editClosing    func(*wireValue)
		rejectBatch    bool
		cancelInBatch  bool
		cancelInVerify bool
		changeFence    bool
		wantRequests   int32
		wantVerify     bool
		wantPlan       bool
		wantError      error
	}{
		{name: "verified within two request bracket", wantRequests: 2, wantVerify: true, wantPlan: true},
		{name: "current profile is selected by the owner", current: true, wantRequests: 2, wantVerify: true, wantPlan: true},
		{name: "current profile still needs closing inventory", current: true, changeFence: true, wantRequests: 2, wantVerify: true, wantError: errOwnerUnavailable},
		{name: "changed trailing inventory", changeFence: true, wantRequests: 2, wantVerify: true, wantError: errOwnerUnavailable},
		{name: "authoritatively missing", editBatch: func(r *wireResponse) {
			r.Results[1].Result, r.Results[1].Value = statusevidence.MissingOrMismatch, nil
		}, wantRequests: 2},
		{name: "partial response", editBatch: func(r *wireResponse) {
			r.Results = r.Results[:1]
		}, wantRequests: 1, wantError: errMalformedEvidence},
		{name: "reordered response", editBatch: func(r *wireResponse) {
			r.Results[0], r.Results[1] = r.Results[1], r.Results[0]
		}, wantRequests: 1, wantError: errMalformedEvidence},
		{name: "duplicate response item id", editBatch: func(r *wireResponse) {
			r.Results[1].ItemID = r.Results[0].ItemID
		}, wantRequests: 1, wantError: errMalformedEvidence},
		{name: "foreign response target", editBatch: func(r *wireResponse) {
			r.Results[1].Target.TargetID = "different-target"
		}, wantRequests: 1, wantError: errMalformedEvidence},
		{name: "foreign response scope", editBatch: func(r *wireResponse) {
			r.Scope.AssignmentGeneration++
		}, wantRequests: 1, wantError: errMalformedEvidence},
		{name: "replayed response", editBatch: func(r *wireResponse) {
			r.RequestID = "old-profile-request"
		}, wantRequests: 1, wantError: errMalformedEvidence},
		{name: "stale leading fence", editBatch: func(r *wireResponse) {
			r.Results[0].Value.ReadAt = r.Results[0].Value.MeasuredAt
		}, wantRequests: 1, wantError: errOwnerUnavailable},
		{name: "negative plan with data", editBatch: func(r *wireResponse) {
			r.Results[1].Result = statusevidence.MissingOrMismatch
		}, wantRequests: 1, wantError: errMalformedEvidence},
		{name: "unsupported batch", rejectBatch: true, wantRequests: 1, wantError: errOwnerUnavailable},
		{name: "canceled batch", cancelInBatch: true, wantRequests: 1, wantError: errOwnerUnavailable},
		{name: "canceled before closing fence", cancelInVerify: true, wantRequests: 1, wantVerify: true, wantError: errOwnerUnavailable},
		{name: "signed inventory brackets independent proposal verification", proposal: true, expected: payloadTestPlan,
			wantRequests: 2, wantVerify: true, wantPlan: true},
		{name: "proposal requires signed inventory", proposal: true, wantError: errUnresolvedTarget},
		{name: "proposal disagrees with signed inventory", proposal: true, expected: payloadTestImage,
			wantRequests: 2, wantError: ErrWorkloadProfileProposalInventoryMismatch},
		{name: "proposal needs a stable close to confirm stale inventory", proposal: true, expected: payloadTestImage, changeFence: true,
			wantRequests: 2, wantError: errOwnerUnavailable},
		{name: "proposal without federation", proposal: true, expected: payloadTestPlan, unfederated: true,
			wantRequests: 1, wantError: errOwnerUnavailable},
		{name: "proposal mismatch still closes", proposal: true, expected: payloadTestPlan, materialDiff: true,
			wantRequests: 2, wantVerify: true},
		{name: "proposal absence still closes", proposal: true, expected: payloadTestPlan, editBatch: func(r *wireResponse) {
			r.Results[1].Result, r.Results[1].Value = statusevidence.MissingOrMismatch, nil
		}, wantRequests: 2},
		{name: "proposal rejects repeated snapshot despite a fresh request ID", proposal: true, expected: payloadTestPlan,
			editClosing:  func(fence *wireValue) { fence.SnapshotID = "opening-proposal-fence" },
			wantRequests: 2, wantVerify: true, wantError: errOwnerUnavailable},
		{name: "proposal rejects a regressed read time", proposal: true, expected: payloadTestPlan,
			editClosing:  func(fence *wireValue) { fence.ReadAt = timestamp{fence.ReadAt.Add(-time.Second)} },
			wantRequests: 2, wantVerify: true, wantError: errOwnerUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls atomic.Int32
			requestIDs := make(chan string, 2)
			path, kind := workloadReadbackPath, workloadPlanKind
			if tc.proposal {
				path, kind = workloadProfileProposalPath, workloadProfileProposalKind
			}
			owner := ownerConfigForTest(t, ca, "ordered-profile-plan", func(w http.ResponseWriter, req *http.Request) {
				packet := readTestPacketAt(t, req, path)
				n := calls.Add(1)
				leading := n == 1
				fenceID, count := "plan", 1
				if leading {
					fenceID, count = profileFenceItemID, 2
				}
				if req.URL.Path != path || n > 2 || len(packet.Items) != count || packet.Scope != scope ||
					!ownerhttp.MatchesPeerURI(req.TLS.PeerCertificates[0], inspector) {
					t.Error("unexpected ordered profile request or reader identity")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				fenceItem := packet.Items[0]
				fenceSelector, ok := fenceItem.Selector.(map[string]any)
				if fenceItem.ItemID != fenceID || fenceItem.Kind != "fence" || fenceItem.Target != target || !ok || len(fenceSelector) != 0 {
					t.Error("unexpected exact fence row")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				requestIDs <- packet.RequestID
				now := time.Now().UTC()
				revision, unresolved := scope.SpecRevision, 0
				fence := profileFenceData{InstalledFence: fenceData{Generation: scope.AssignmentGeneration, Revision: &revision},
					State: "open", InventoryDigest: payloadTestPlan, UnresolvedCount: &unresolved}
				if !leading && tc.changeFence {
					fence.InventoryDigest = payloadTestImage
				}
				reply := negativeResponse(packet)
				// The generic evidence fixture reverses rows; a plan owner
				// serving the ordered pair replies in request order.
				if leading {
					reply.Results[0], reply.Results[1] = reply.Results[1], reply.Results[0]
				}
				fenceValue := &wireValue{SnapshotID: "fence-" + packet.RequestID, MeasuredAt: timestamp{now.Add(-time.Minute)}, ReadAt: timestamp{now}}
				if leading && tc.proposal {
					fenceValue.SnapshotID = "opening-proposal-fence"
				}
				if !leading && tc.editClosing != nil {
					tc.editClosing(fenceValue)
				}
				fenceValue.Data, _ = json.Marshal(fence)
				reply.Results[0].Result, reply.Results[0].Value = statusevidence.Confirmed, fenceValue
				if leading {
					planItem := packet.Items[1]
					selector, ok := planItem.Selector.(map[string]any)
					selectionMatches := len(selector) == 2 && selector["profileId"] == query.ProfileID
					if tc.current {
						selectionMatches = len(selector) == 1
					}
					if planItem.ItemID != profilePlanItemID || planItem.Kind != kind || planItem.Target != target ||
						!ok || !selectionMatches || selector["componentId"] != query.ComponentID {
						t.Error("unexpected exact plan row")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					if tc.rejectBatch {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					planValue := &wireValue{SnapshotID: "measured-plan", MeasuredAt: timestamp{now}, ReadAt: timestamp{now}}
					data := profileOwnerTestPlan(query.ProfileID)
					if tc.proposal {
						data.VaultAuthMount, data.VaultRole = "", ""
						data.DirectDelivery = &DirectDeliveryPlan{
							ConfigMap: "workload.delivery", MaterialDigest: testPlanDigest, SubjectTokenAudience: "urn:kaname:exchange",
						}
						if !tc.unfederated {
							data.DirectDelivery.FederationTokenAudience = "urn:kaname:federation"
						}
					}
					planValue.Data, _ = json.Marshal(data)
					reply.Results[1].Result, reply.Results[1].Value = statusevidence.Confirmed, planValue
					if tc.editBatch != nil {
						tc.editBatch(&reply)
					}
					if tc.cancelInBatch {
						cancel()
					}
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(reply)
			})
			verified := false
			cfg := WorkloadPlanConfig{InstallationID: installation, Target: target,
				OrderedProfileRead: true, Owner: ownerhttp.Config{Origin: owner.Origin, PeerURI: owner.PeerURI,
					RootCAs: owner.RootCAs, ClientCertificate: credential}}
			verify := func(_ context.Context, plan *WorkloadPlan) (bool, error) {
				if verified || calls.Load() != 1 || plan.Scope != query.Scope || plan.Target != target ||
					plan.ComponentID != query.ComponentID || plan.ProfileID != query.ProfileID {
					t.Fatalf("native verification received an invalid plan: %+v", plan)
				}
				verified = true
				if tc.cancelInVerify {
					cancel()
				}
				return !tc.materialDiff, nil
			}
			var plan *WorkloadPlan
			var err error
			if tc.proposal {
				reader, openErr := NewWorkloadProfileProposalReader(cfg, verify)
				if openErr != nil {
					t.Fatal(openErr)
				}
				plan, err = reader.ReadWorkloadProfileProposal(ctx, profileQuery, tc.expected)
			} else {
				reader, openErr := NewWorkloadProfileReader(cfg, verify)
				if openErr != nil {
					t.Fatal(openErr)
				}
				if tc.current {
					if unlike, err := reader.ReadCurrentWorkloadProfile(ctx, profileQuery); unlike != nil || !errors.Is(err, errUnresolvedTarget) {
						t.Fatal("current profile read accepted an explicit profile selector")
					}
					current := profileQuery
					current.ProfileID = ""
					if unlike, err := reader.ReadWorkloadProfile(ctx, current); unlike != nil || !errors.Is(err, errUnresolvedTarget) {
						t.Fatal("explicit profile read selected a current profile")
					}
					plan, err = reader.ReadCurrentWorkloadProfile(ctx, current)
				} else {
					plan, err = reader.ReadWorkloadProfile(ctx, profileQuery)
				}
			}
			if !errors.Is(err, tc.wantError) || (plan != nil) != tc.wantPlan || verified != tc.wantVerify || calls.Load() != tc.wantRequests {
				t.Fatalf("plan=%t verify=%t calls=%d error=%v, want plan=%t verify=%t calls=%d error=%v",
					plan != nil, verified, calls.Load(), err, tc.wantPlan, tc.wantVerify, tc.wantRequests, tc.wantError)
			}
			if len(requestIDs) != int(tc.wantRequests) {
				t.Fatalf("recorded %d validated requests, want %d", len(requestIDs), tc.wantRequests)
			}
			if tc.wantRequests == 0 {
				return
			}
			if first := <-requestIDs; !wireIDPattern.MatchString(first) {
				t.Fatal("invalid leading request identity")
			} else if tc.wantRequests == 2 {
				last := <-requestIDs
				if !wireIDPattern.MatchString(last) || last == first {
					t.Fatal("closing fence must use a fresh request identity")
				}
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
