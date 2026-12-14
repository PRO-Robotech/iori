// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	retirementTestSelector = `{"componentId":"former","componentKind":"worker","placementSnapshotId":"past-placement","removedAtRevision":"7"}`
	retirementTestSlotA    = `{"clusterId":"cluster-a","deploymentUid":"deployment-a","namespaceUid":"namespace-a","targetId":"actual-owner"}`
	retirementTestSlotB    = `{"clusterId":"cluster-b","deploymentUid":"deployment-b","namespaceUid":"namespace-b","targetId":"previous-owner"}`
)

func retirementTestDigest(canonical string) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(canonical)))
}

func retirementTestSlot(identity, disposition string) string {
	return strings.TrimSuffix(identity, "}") + `,"disposition":"` + disposition + `"}`
}

func retirementTestData(slots, digest string) string {
	return fmt.Sprintf(`{"componentId":"former","componentKind":"worker","removedAtRevision":"7","installedFence":{"generation":"5","revision":"9"},"slots":%s,"coverageDigest":%q}`,
		slots, digest)
}

func TestRetiredWorkloadRequiresIndependentCompleteCoverage(t *testing.T) {
	current := store.FenceTarget{Kind: "workloads", TargetID: "actual-owner"}
	predecessor := store.FenceTarget{Kind: "workloads", TargetID: "previous-owner"}
	route := store.FenceTarget{Kind: "routes", TargetID: "route-owner"}
	targets := []store.FenceTarget{predecessor, route, current}
	scope := testReadScope(t, targets)
	request := statusevidence.ReadRequest{Scope: scope, ProtectedTargets: targets, Items: []statusevidence.ReadItem{
		{ID: "i1", Kind: statusevidence.KindRetiredWorkload, ComponentID: "former", ComponentKind: "worker", RemovedAtRevision: 7, SnapshotID: "past-placement"},
		{ID: "i2", Kind: statusevidence.KindInstances, ComponentID: "active", InstanceIDs: []string{"pod-a"}, ObservedAt: time.Now().UTC()},
	}}
	completeDigest := retirementTestDigest("[" + retirementTestSlotA + "," + retirementTestSlotB + "]")
	complete := retirementTestData("["+retirementTestSlot(retirementTestSlotA, "drained")+","+
		retirementTestSlot(retirementTestSlotB, "adopted")+"]", completeDigest)
	subset := "[" + retirementTestSlot(retirementTestSlotA, "never_applied") + "]"
	subsetDigest := retirementTestDigest("[" + retirementTestSlotA + "]")
	emptyDigest := retirementTestDigest("[]")
	outside := strings.Replace(retirementTestSlotB, predecessor.TargetID, route.TargetID, 1)
	outsideDigest := retirementTestDigest("[" + outside + "]")
	empty := ""
	type scenario struct {
		name, data     string
		coverage       *string
		legacyCoverage *string
		snapshot       string
		changeScope    bool
		placementError bool
		expectedSlots  int
	}
	scenarios := []scenario{
		{name: "complete", data: complete, coverage: &completeDigest, expectedSlots: 2},
		{name: "explicitly empty", data: retirementTestData("[]", emptyDigest), coverage: &emptyDigest, expectedSlots: 0},
		{name: "self-consistent subset", data: retirementTestData(subset, subsetDigest), coverage: &completeDigest, expectedSlots: -1},
		{name: "subset with copied digest", data: retirementTestData(subset, completeDigest), coverage: &completeDigest, expectedSlots: -1},
		{name: "target ID in wrong signed class", data: retirementTestData("["+retirementTestSlot(outside, "drained")+"]", outsideDigest),
			coverage: &outsideDigest, expectedSlots: -1},
		{name: "different snapshot", data: complete, coverage: &completeDigest, snapshot: "different", expectedSlots: -1},
		{name: "different response scope", data: complete, coverage: &completeDigest, changeScope: true, expectedSlots: -1},
		{name: "fence from another generation", data: strings.Replace(complete, `"generation":"5"`, `"generation":"4"`, 1),
			coverage: &completeDigest, expectedSlots: -1},
		{name: "fence from another revision", data: strings.Replace(complete, `"revision":"9"`, `"revision":"10"`, 1),
			coverage: &completeDigest, expectedSlots: -1},
		{name: "missing placement coverage", data: complete, placementError: true, expectedSlots: -1},
		{name: "malformed placement coverage", data: complete, coverage: &empty, placementError: true, expectedSlots: -1},
		{name: "unexpected legacy coverage", data: complete, coverage: &completeDigest, legacyCoverage: &empty, placementError: true, expectedSlots: -1},
	}
	wireScope, err := newWireScope(placementTestInstallation, scope)
	if err != nil {
		t.Fatal(err)
	}
	ca := newTransportTestCA(t)
	var mode atomic.Pointer[scenario]
	var calls atomic.Int32
	instanceOwner := ownerConfigForTest(t, ca, "instance-evidence", func(w http.ResponseWriter, r *http.Request) {
		packet := readTestPacket(t, r)
		if packet.Scope != wireScope || len(packet.Items) != 1 || packet.Items[0].Kind != statusevidence.KindInstances ||
			packet.Items[0].Target != current {
			t.Error("instance lookup reached a mismatched owner or scope")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(negativeResponse(packet))
	})
	placementConfig := placementOwnerConfig(t, ca, func(w http.ResponseWriter, r *http.Request) {
		packet := readPlacementTestRequest(t, r)
		if packet.Scope != wireScope || len(packet.Items) != 2 {
			t.Error("placement lost the exact request scope or batch")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		item := packet.Items[0]
		var selector retiredWorkloadSelector
		var expected retiredWorkloadSelector
		digest := retirementTestDigest(`{"itemId":"i1","kind":"retired_workload","selector":` + retirementTestSelector + "}")
		if item.Kind != statusevidence.KindRetiredWorkload || item.ItemID != "i1" || item.SelectorDigest != digest ||
			decodeObject(item.Selector, &selector) != nil || decodeObject([]byte(retirementTestSelector), &expected) != nil || selector != expected ||
			packet.Items[1].Kind != statusevidence.KindInstances || packet.Items[1].ItemID != "i2" {
			t.Error("placement did not get the exact retirement and instance selectors")
		}
		test := mode.Load()
		reply := placementResponse{Version: packet.Version, RequestID: packet.RequestID, Scope: packet.Scope,
			Results: []placementSelection{
				{ItemID: "i2", SelectorDigest: packet.Items[1].SelectorDigest, Target: current, CoverageDigest: test.legacyCoverage},
				{ItemID: "i1", SelectorDigest: item.SelectorDigest, Target: current, CoverageDigest: test.coverage},
			}}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	})
	effectOwner := ownerConfigForTest(t, ca, "retirement-evidence", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		packet := readTestPacket(t, r)
		if packet.Scope != wireScope || len(packet.Items) != 1 || packet.Items[0].Kind != statusevidence.KindRetiredWorkload ||
			packet.Items[0].Target != current {
			t.Error("readback lost the placement or exact scope")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		selector, err := json.Marshal(packet.Items[0].Selector)
		if err != nil || string(selector) != retirementTestSelector {
			t.Errorf("readback requested the wrong selector %s", selector)
		}
		reply := negativeResponse(packet)
		test := mode.Load()
		if test.changeScope {
			reply.Scope.Address.ProjectID = "another-project"
		}
		snapshot := test.snapshot
		if snapshot == "" {
			snapshot = "past-placement"
		}
		now := timestamp{time.Now().UTC()}
		reply.Results[0].Result = statusevidence.Confirmed
		reply.Results[0].Value = &wireValue{SnapshotID: snapshot, MeasuredAt: now, ReadAt: now, Data: json.RawMessage(test.data)}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	})
	placement, err := NewPlacement(placementTestInstallation, placementConfig)
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(Config{InstallationID: placementTestInstallation, Owners: []OwnerConfig{instanceOwner, effectOwner},
		Targets: []TargetBinding{{current, instanceOwner.ID}}, RetirementTargets: []TargetBinding{{current, effectOwner.ID}}}, placement)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range scenarios {
		t.Run(test.name, func(t *testing.T) {
			mode.Store(&test)
			before := calls.Load()
			result, err := client.ReadStatusEvidence(t.Context(), request)
			if test.expectedSlots < 0 {
				expectedCalls := before + 1
				if test.placementError {
					expectedCalls = before
				}
				if err == nil || result.Items != nil || calls.Load() != expectedCalls {
					t.Fatalf("invalid proof gave evidence or unexpected owner calls: %+v (%v), calls %d", result, err, calls.Load()-before)
				}
				return
			}
			if err != nil || result.Scope != scope || len(result.Items) != 2 || calls.Load() != before+1 {
				t.Fatalf("expected one complete scoped readback: %+v (%v)", result, err)
			}
			row := result.Items[0]
			proof := row.WorkloadRetirement
			if row.Result != statusevidence.Confirmed || row.SnapshotID != "past-placement" || proof == nil ||
				proof.ComponentID != "former" || proof.ComponentKind != "worker" || proof.RemovedAtRevision != 7 ||
				proof.CoverageDigest != *test.coverage || proof.Slots == nil || len(proof.Slots) != test.expectedSlots ||
				proof.InstalledFence == nil || *proof.InstalledFence != (statusevidence.Fence{Generation: 5, Revision: 9}) ||
				result.Items[1].Result != statusevidence.MissingOrMismatch || result.Items[1].WorkloadRetirement != nil {
				t.Fatalf("incorrect retirement projection: %+v", result)
			}
		})
	}
}

func TestRetiredWorkloadRejectsInvalidSlotProof(t *testing.T) {
	item := statusevidence.ReadItem{Kind: statusevidence.KindRetiredWorkload, ComponentID: "former", ComponentKind: "worker", RemovedAtRevision: 7}
	slotA := retirementTestSlot(retirementTestSlotA, "drained")
	slotB := retirementTestSlot(retirementTestSlotB, "never_applied")
	for _, test := range []struct{ name, slots, identities string }{
		{name: "null", slots: "null", identities: "[]"},
		{name: "duplicate identity with different disposition", slots: "[" + slotA + "," + retirementTestSlot(retirementTestSlotA, "adopted") + "]",
			identities: "[" + retirementTestSlotA + "," + retirementTestSlotA + "]"},
		{name: "unsorted", slots: "[" + slotB + "," + slotA + "]", identities: "[" + retirementTestSlotB + "," + retirementTestSlotA + "]"},
		{name: "unconfirmed disposition", slots: "[" + retirementTestSlot(retirementTestSlotA, "unavailable") + "]", identities: "[" + retirementTestSlotA + "]"},
		{name: "missing disposition", slots: "[" + retirementTestSlotA + "]", identities: "[" + retirementTestSlotA + "]"},
		{name: "missing deployment UID", slots: strings.Replace("["+slotA+"]", `"deploymentUid":"deployment-a",`, "", 1), identities: "[" + retirementTestSlotA + "]"},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := retirementTestData(test.slots, retirementTestDigest(test.identities))
			if err := decodeData(json.RawMessage(data), item, new(statusevidence.ReadEvidence)); err == nil {
				t.Fatal("invalid slot proof decoded")
			}
		})
	}
	digest := retirementTestDigest("[]")
	valid := retirementTestData("[]", digest)
	for _, test := range []struct{ name, old, new string }{
		{name: "missing slot array", old: `"slots":[],`},
		{name: "noncanonical removal revision", old: `"7"`, new: `"07"`},
		{name: "other component", old: `"former"`, new: `"another"`},
		{name: "other component kind", old: `"worker"`, new: `"web"`},
		{name: "other removal revision", old: `"7"`, new: `"8"`},
		{name: "missing fence", old: `"installedFence":{"generation":"5","revision":"9"},`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := decodeData(json.RawMessage(strings.Replace(valid, test.old, test.new, 1)), item, new(statusevidence.ReadEvidence)); err == nil {
				t.Fatal("malformed workload proof decoded")
			}
		})
	}
}

func TestRetiredWorkloadSlotLimit(t *testing.T) {
	slots := make([]retiredWorkloadSlotData, 257)
	for i := range slots {
		slots[i] = retiredWorkloadSlotData{
			TargetID: "target", ClusterID: "cluster", NamespaceUID: "namespace",
			DeploymentUID: fmt.Sprintf("deployment-%03d", i), Disposition: "drained",
		}
	}
	if _, err := workloadRetirementCoverageDigest(slots[:256]); err != nil {
		t.Fatalf("256 distinct physical slots rejected: %v", err)
	}
	if _, err := workloadRetirementCoverageDigest(slots); err == nil {
		t.Fatal("accepted 257 physical slots")
	}
}
