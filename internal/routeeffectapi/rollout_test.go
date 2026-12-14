// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeeffectapi

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

const rolloutTargetFields = `,"targetId":"workload-target"`

var (
	rolloutCommandFields = rolloutTargetFields + `,"commandId":"edit-1","changeDigest":"` + testDigest + `"`
	rolloutReserveFields = rolloutCommandFields + `,"previousEpoch":"9007199254740992"`
	rolloutSettleFields  = rolloutCommandFields + `,"epoch":"9007199254740993"`
)

func TestRolloutControlDispatchesExactSlotOperations(t *testing.T) {
	const slot = `,"slot":{"targetId":"workload-target","clusterId":"cluster","namespaceUid":"namespace",` +
		`"deploymentUid":"deployment","epoch":"9007199254740993","edit":{"pair":`
	const predecessor = `{"assignmentGeneration":"6","specRevision":"10","protectedTargetsDigest":"`
	const predecessorController = "controller-6"
	const editFields = `,"commandId":"edit-1","changeDigest":"`

	owner := newRolloutStub()
	handler := rolloutHandler(t, owner, true)
	peer := testTLS(t, testPeer)
	reservation := owner.reservation
	previous := *owner.progress.Edit
	for _, tc := range []struct {
		action string
		fields string
		reply  string
		calls  []rolloutCall
	}{
		{enableRollout, "", "", []rolloutCall{{action: enableRollout, fence: testFence}}},
		{readSlot, rolloutTargetFields,
			slot + predecessor + testDigest + `"},"controllerId":"` + predecessorController + `"` +
				editFields + testDigest + `"},"result":"applied","settledAt":` + testObservation + `}`,
			[]rolloutCall{{action: readSlot, fence: testFence, target: reservation.Slot.TargetID}}},
		{reserveSlot, rolloutReserveFields,
			slot + testPairJSON + `,"controllerId":"` + testFence.ControllerID + `"` + editFields + testDigest + `"}}`,
			[]rolloutCall{{action: reserveSlot, fence: testFence, change: reservation.Change}}},
		{settleSlot, rolloutSettleFields, "", []rolloutCall{
			{action: readSlot, fence: testFence, target: reservation.Slot.TargetID},
			{action: settleSlot, fence: testFence, edit: previous},
		}},
	} {
		t.Run(tc.action, func(t *testing.T) {
			owner.calls = nil
			if tc.action == settleSlot {
				owner.progress.Result, owner.progress.SettledAt = "", nil
			}
			w := post(handler, peer, packet(tc.action, tc.fields), nil)
			want := `{"version":1,"action":"` + tc.action + `"` + tc.reply + `}`
			if w.Code != http.StatusOK || !equalJSON(w.Body.String(), want) || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("got %d %s, want 200 %s", w.Code, w.Body, want)
			}
			if !slices.Equal(owner.calls, tc.calls) {
				t.Fatalf("owner calls = %+v, want %+v", owner.calls, tc.calls)
			}
		})
	}
}

func TestCheckedRolloutControlRequiresExactScopedLayout(t *testing.T) {
	const slotA = `{"targetId":"slot-a","clusterId":"cluster","namespaceUid":"namespace","deploymentUid":"deployment-a"}`
	const slotB = `{"targetId":"slot-b","clusterId":"cluster","namespaceUid":"namespace","deploymentUid":"deployment-b"}`
	const route = `,"routeId":"route-1","routeVersion":"v1"`
	layout := route + `,"slots":[` + slotA + `,` + slotB + `]`
	peer := testTLS(t, testPeer)
	scope := ownercontrol.Scope{InstallationID: testScope.InstallationID, ControllerID: testFence.ControllerID,
		Address: fenceproof.Address(testScope.Address), Target: store.FenceTarget{Kind: "routes", TargetID: testScope.TargetID}}
	owner := &checkedRolloutStub{rolloutStub: newRolloutStub()}
	handler := rolloutHandler(t, owner, true)
	for _, test := range []struct {
		name   string
		fields string
		scoped bool
		status int
	}{
		{"legacy path", layout, false, http.StatusBadRequest},
		{"route alias", strings.Replace(layout, `"route-1"`, `"another-route"`, 1), true, http.StatusConflict},
		{"route version", strings.Replace(layout, `"v1"`, `"v2"`, 1), true, http.StatusConflict},
		{"missing standby", route + `,"slots":[` + slotA + `]`, true, http.StatusBadRequest},
		{"duplicate target", route + `,"slots":[` + slotA + `,` + slotA + `]`, true, http.StatusBadRequest},
		{"noncanonical order", route + `,"slots":[` + slotB + `,` + slotA + `]`, true, http.StatusBadRequest},
		{"unknown physical field", strings.Replace(layout, `"namespaceUid"`, `"namespaceUID"`, 1), true, http.StatusBadRequest},
		{"duplicate physical field", strings.Replace(layout, `"deploymentUid":"deployment-a"`, `"deploymentUid":"deployment-a","deploymentU\u0069d":"deployment-a"`, 1), true, http.StatusBadRequest},
		{"exact", layout, true, http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			owner.slots = nil
			body := packet(enableRolloutChecked, test.fields)
			var mutate func(*http.Request)
			if test.scoped {
				wrapped, err := ownercontrol.Wrap(scope, json.RawMessage(body))
				if err != nil {
					t.Fatal(err)
				}
				body = string(wrapped)
				mutate = func(r *http.Request) { r.URL.Path = ownercontrol.Path }
			}
			w := post(handler, peer, body, mutate)
			if w.Code != test.status {
				t.Fatalf("guarded control = %d %s, want %d", w.Code, w.Body, test.status)
			}
			if test.status != http.StatusOK {
				if len(owner.slots) != 0 {
					t.Fatalf("rejected control dispatched slots %+v", owner.slots)
				}
				return
			}
			want := []routeledger.DeploymentSlot{
				{TargetID: "slot-a", ClusterID: "cluster", NamespaceUID: "namespace", DeploymentUID: "deployment-a"},
				{TargetID: "slot-b", ClusterID: "cluster", NamespaceUID: "namespace", DeploymentUID: "deployment-b"},
			}
			if owner.scope != testScope || owner.fence != testFence || !slices.Equal(owner.slots, want) {
				t.Fatalf("wrong exact guarded layout: %+v", owner)
			}
		})
	}
}

type checkedRolloutStub struct {
	*rolloutStub
	fence routeledger.Fence
	scope routeledger.Scope
	slots []routeledger.DeploymentSlot
}

func (s *checkedRolloutStub) EnableRolloutSlotsChecked(_ context.Context, fence routeledger.Fence, scope routeledger.Scope, slots []routeledger.DeploymentSlot) error {
	s.fence, s.scope, s.slots = fence, scope, slots
	return nil
}

func TestReadSlotReportsDeactivationAsItsOwnOutcome(t *testing.T) {
	owner := newRolloutStub()
	owner.progress.Result = routeledger.SlotDeactivated
	w := post(rolloutHandler(t, owner, true), testTLS(t, testPeer), packet(readSlot, rolloutTargetFields), nil)
	var reply struct {
		Slot struct {
			Result string `json:"result"`
		} `json:"slot"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &reply); w.Code != http.StatusOK || err != nil || reply.Slot.Result != "deactivated" {
		t.Fatalf("read-slot returned %d %s (%v)", w.Code, w.Body, err)
	}
}

func TestRolloutControlRejectsUnexpectedFieldsBeforeDispatch(t *testing.T) {
	owner := newRolloutStub()
	handler := rolloutHandler(t, owner, true)
	peer := testTLS(t, testPeer)
	for _, tc := range []struct {
		name, action, fields string
	}{
		{"enable target override", enableRollout, rolloutTargetFields},
		{"enable scope override", enableRollout, `,"scope":{"targetId":"other-route"}`},
		{"rollout target override", readRollout, rolloutTargetFields},
		{"rollout caller traffic assertion", readRollout, `,"inFlight":"0"`},
		{"read without target", readSlot, ""},
		{"read target alias", readSlot, `,"TargetId":"workload-target"`},
		{"read invalid target", readSlot, `,"targetId":"workload/target"`},
		{"reserve missing prior epoch", reserveSlot, rolloutCommandFields},
		{"reserve uses settlement epoch", reserveSlot, rolloutSettleFields},
		{"reserve numeric prior epoch", reserveSlot, rolloutCommandFields + `,"previousEpoch":0`},
		{"reserve noncanonical prior epoch", reserveSlot, rolloutCommandFields + `,"previousEpoch":"00"`},
		{"reserve incorrect digest", reserveSlot, strings.Replace(rolloutReserveFields, testDigest, "invalid", 1)},
		{"reserve duplicate target", reserveSlot, rolloutReserveFields + `,"targetI\u0064":"workload-target"`},
		{"settle uses prior epoch", settleSlot, rolloutReserveFields},
		{"settle zero epoch", settleSlot, rolloutCommandFields + `,"epoch":"0"`},
		{"settle controller override", settleSlot, rolloutSettleFields + `,"controllerId":"other"`},
		{"settle caller result", settleSlot, rolloutSettleFields + `,"result":"applied"`},
		{"settle caller edit", settleSlot, rolloutSettleFields + `,"edit":{"epoch":"9007199254740993"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := post(handler, peer, packet(tc.action, tc.fields), nil)
			if w.Code != http.StatusBadRequest || len(owner.calls) != 0 {
				t.Fatalf("got %d %s with owner calls %+v, want 400 before dispatch", w.Code, w.Body, owner.calls)
			}
		})
	}
}

func TestReadRolloutReturnsOneFencedTrafficSnapshot(t *testing.T) {
	owner := newRolloutStub()
	handler := rolloutHandler(t, owner, true)
	peer := testTLS(t, testPeer)
	w := post(handler, peer, packet(readRollout, ""), nil)
	want := `{"version":1,"action":"read-rollout","gate":{"pair":` + testPairJSON + `,"open":false,"edgeVersion":"8"},` +
		`"rollout":{"poolCommandId":"publication","slots":[` +
		`{"targetId":"other-slot","clusterId":"cluster","namespaceUid":"namespace","deploymentUid":"older",` +
		`"epoch":"0","accepting":false,"inFlight":"9007199254740993"},` +
		`{"targetId":"workload-target","clusterId":"cluster","namespaceUid":"namespace","deploymentUid":"deployment",` +
		`"epoch":"0","accepting":true,"inFlight":"0"}]}}`
	if w.Code != http.StatusOK || !equalJSON(w.Body.String(), want) ||
		!slices.Equal(owner.calls, []rolloutCall{{action: readRollout, fence: testFence}}) {
		t.Fatalf("rollout progress = %d %s, calls %+v", w.Code, w.Body, owner.calls)
	}
	owner.rolloutProgress.Slots[0].Accepting = true
	w = post(handler, peer, packet(readRollout, ""), nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("claimed multiple accepting slots = %d %s", w.Code, w.Body)
	}
}

func TestRolloutSettlementRequiresExactRecordedEdit(t *testing.T) {
	peer := testTLS(t, testPeer)
	for _, tc := range []struct {
		name, fields string
		noEdit       bool
	}{
		{"different epoch", rolloutCommandFields + `,"epoch":"9007199254740992"`, false},
		{"different command", strings.Replace(rolloutSettleFields, `"edit-1"`, `"another-command"`, 1), false},
		{"different digest", strings.Replace(rolloutSettleFields, testDigest, "sha256:"+strings.Repeat("b", 64), 1), false},
		{"no recorded edit", rolloutSettleFields, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := newRolloutStub()
			if tc.noEdit {
				owner.progress = routeledger.SlotProgress{DeploymentSlot: owner.reservation.Slot}
			}
			handler := rolloutHandler(t, owner, true)
			w := post(handler, peer, packet(settleSlot, tc.fields), nil)
			want := []rolloutCall{{action: readSlot, fence: testFence, target: owner.reservation.Slot.TargetID}}
			if w.Code != http.StatusConflict || !slices.Equal(owner.calls, want) {
				t.Fatalf("got %d %s with owner calls %+v, want 409 and %+v", w.Code, w.Body, owner.calls, want)
			}
		})
	}
}

func TestRolloutDisabledPreservesLegacyRouteControl(t *testing.T) {
	owner := newRolloutStub()
	handler := rolloutHandler(t, owner, false)
	peer := testTLS(t, testPeer)
	for _, tc := range []struct{ action, fields string }{
		{enableRollout, ""}, {readRollout, ""}, {readSlot, rolloutTargetFields}, {reserveSlot, rolloutReserveFields}, {settleSlot, rolloutSettleFields},
	} {
		t.Run(tc.action, func(t *testing.T) {
			w := post(handler, peer, packet(tc.action, tc.fields), nil)
			if w.Code != http.StatusBadRequest || len(owner.calls) != 0 {
				t.Fatalf("got %d %s with owner calls %+v, want 400 without dispatch", w.Code, w.Body, owner.calls)
			}
		})
	}
	for _, tc := range []struct{ action, fields string }{{readOpen, ""}, {publishPool, testPublishPoolFields}} {
		w := post(handler, peer, packet(tc.action, tc.fields), nil)
		if w.Code != http.StatusOK || owner.ownerStub.action != tc.action || owner.ownerStub.fence != testFence || len(owner.calls) != 0 {
			t.Fatalf("legacy %s got %d %s with rollout calls %+v", tc.action, w.Code, w.Body, owner.calls)
		}
	}
	_, err := New(Config{Scope: testScope, ControllerID: testFence.ControllerID, PeerURI: testPeer, Rollout: true}, &ownerStub{})
	if err != routeledger.ErrInvalid {
		t.Fatalf("enabled rollout with legacy owner error = %v", err)
	}
}

func rolloutHandler(t *testing.T, owner Owner, enabled bool) http.Handler {
	t.Helper()
	handler, err := New(Config{Scope: testScope, ControllerID: testFence.ControllerID, PeerURI: testPeer, Rollout: enabled}, owner)
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

type rolloutCall struct {
	action string
	fence  routeledger.Fence
	target string
	change routeledger.SlotChange
	edit   routeledger.SlotEdit
}

type rolloutStub struct {
	ownerStub
	calls           []rolloutCall
	reservation     routeledger.SlotEdit
	progress        routeledger.SlotProgress
	rolloutProgress routeledger.RolloutProgress
}

func newRolloutStub() *rolloutStub {
	slot := routeledger.DeploymentSlot{TargetID: "workload-target", ClusterID: "cluster", NamespaceUID: "namespace", DeploymentUID: "deployment"}
	change := routeledger.SlotChange{TargetID: slot.TargetID, CommandID: "edit-1", ChangeDigest: testDigest, PreviousEpoch: 9007199254740992}
	reservation := routeledger.SlotEdit{Slot: slot, Fence: testFence, Change: change, Epoch: change.PreviousEpoch + 1}
	previous := reservation
	previous.Fence.Generation, previous.Fence.Revision, previous.Fence.ControllerID = 6, 10, "controller-6"
	return &rolloutStub{reservation: reservation, progress: routeledger.SlotProgress{DeploymentSlot: slot, Epoch: previous.Epoch,
		Edit: &previous, Result: routeledger.SlotApplied, SettledAt: &testTime}, rolloutProgress: routeledger.RolloutProgress{
		FenceState: routeledger.FenceState{Fence: testFence, EdgeVersion: 8}, PoolCommandID: "publication",
		Slots: []routeledger.RolloutSlotProgress{
			{SlotProgress: routeledger.SlotProgress{DeploymentSlot: routeledger.DeploymentSlot{TargetID: "other-slot",
				ClusterID: slot.ClusterID, NamespaceUID: slot.NamespaceUID, DeploymentUID: "older"}}, InFlight: 9007199254740993},
			{SlotProgress: routeledger.SlotProgress{DeploymentSlot: slot}, Accepting: true},
		},
	}}
}

func (s *rolloutStub) EnableRolloutSlots(_ context.Context, fence routeledger.Fence) error {
	s.calls = append(s.calls, rolloutCall{action: enableRollout, fence: fence})
	return nil
}

func (s *rolloutStub) ReadSlotProgress(_ context.Context, fence routeledger.Fence, target string) (routeledger.SlotProgress, error) {
	s.calls = append(s.calls, rolloutCall{action: readSlot, fence: fence, target: target})
	return s.progress, nil
}

func (s *rolloutStub) ReadRolloutProgress(_ context.Context, fence routeledger.Fence) (routeledger.RolloutProgress, error) {
	s.calls = append(s.calls, rolloutCall{action: readRollout, fence: fence})
	return s.rolloutProgress, nil
}

func (s *rolloutStub) ReserveSlotEdit(_ context.Context, fence routeledger.Fence, change routeledger.SlotChange) (routeledger.SlotEdit, error) {
	s.calls = append(s.calls, rolloutCall{action: reserveSlot, fence: fence, change: change})
	return s.reservation, nil
}

func (s *rolloutStub) SettleSlotEdit(_ context.Context, fence routeledger.Fence, edit routeledger.SlotEdit) error {
	s.calls = append(s.calls, rolloutCall{action: settleSlot, fence: fence, edit: edit})
	return nil
}
