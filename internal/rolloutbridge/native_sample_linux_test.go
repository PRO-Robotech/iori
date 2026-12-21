// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func TestNativeSampleTransportPinsScopeFenceAndPeers(t *testing.T) {
	scope, request := nativeSampleFixture()
	bracket := nativeBracketFixture(scope, request)
	var begins, finishes atomic.Int32
	bracket.finish = func(ctx context.Context, at time.Time) (workloadobservation.SnapshotReceipt, error) {
		finishes.Add(1)
		deadline, ok := ctx.Deadline()
		if !ok || deadline.After(bracket.expiresAt) {
			t.Error("finish deadline exceeds the native observation window")
		}
		return nativeReceiptFixture(scope, request, at), nil
	}
	reconcile := newNativeObservationReconciler(scope, observationTestPin, func(context.Context) (nativeSampleBracket, error) {
		begins.Add(1)
		return bracket, nil
	})
	otherController := newNativeObservationReconciler(scope, observationTestPin, func(context.Context) (nativeSampleBracket, error) {
		return bracket, nil
	})
	var selectOther atomic.Bool
	tasks := startObservationQueue(t, func(ctx context.Context, raw []byte, confirm controlpull.Confirm) ([]byte, error) {
		if selectOther.Load() {
			return otherController(ctx, raw, confirm)
		}
		return reconcile(ctx, raw, confirm)
	})
	handler, err := NewObservationAPI(scope, controller, 0, true, observationTestPin, tasks)
	if err != nil {
		t.Fatal(err)
	}
	material := testCredentials(t)
	server := material.serve(t, material.observer, handler, 0)
	client, err := NewNativeSampleClient(material.config(server, observerPeer, material.controller), scope)
	if err != nil {
		t.Fatal(err)
	}
	wire := client.request(scope.Route, scope.SlotTargetID, request)
	wire.Action = beginSample
	post := func(input nativeSampleRequest, peer tls.Certificate) int {
		t.Helper()
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		return material.postRawWithPeer(t, server, NativeSamplePath, tls.VersionTLS13, peer, string(raw))
	}
	if status := post(wire, material.workload); status != http.StatusForbidden || begins.Load() != 0 {
		t.Fatalf("foreign workload certificate reached the observer: HTTP %d, calls %d", status, begins.Load())
	}
	wrongServer, err := NewNativeSampleClient(material.config(server, workloadPeer, material.controller), scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongServer.BeginSample(t.Context(), scope.Route, scope.SlotTargetID, request); err != routeledger.ErrUnavailable || begins.Load() != 0 {
		t.Fatalf("accepted a foreign native server identity: %v, calls %d", err, begins.Load())
	}
	for _, tc := range []struct {
		name  string
		alter func(*nativeSampleRequest)
	}{
		{"installation", func(r *nativeSampleRequest) { r.Binding.Route.InstallationID = "foreign-installation" }},
		{"address", func(r *nativeSampleRequest) { r.Binding.Route.Address.ProjectID = "foreign-project" }},
		{"route version", func(r *nativeSampleRequest) { r.Binding.Route.RouteVersion = "foreign-version" }},
		{"component", func(r *nativeSampleRequest) { r.Binding.ComponentID = "foreign-component" }},
		{"slot", func(r *nativeSampleRequest) { r.Binding.SlotTargetID = scope.EvidenceTargetID }},
		{"evidence target", func(r *nativeSampleRequest) { r.Binding.EvidenceTargetID = scope.SlotTargetID }},
		{"controller", func(r *nativeSampleRequest) { r.Binding.Fence.ControllerID = "foreign-controller" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			foreign := wire
			tc.alter(&foreign)
			if status := post(foreign, material.controller); status != http.StatusForbidden || begins.Load() != 0 {
				t.Fatalf("foreign scope reached the observer: HTTP %d, calls %d", status, begins.Load())
			}
		})
	}
	for _, tc := range []struct {
		name  string
		alter func(*nativeSampleRequest)
	}{
		{"generation", func(r *nativeSampleRequest) { r.Binding.Fence.Generation-- }},
		{"revision", func(r *nativeSampleRequest) { r.Binding.Fence.Revision++ }},
		{"protected digest", func(r *nativeSampleRequest) {
			r.ProtectedTargets = append(slices.Clone(r.ProtectedTargets), store.FenceTarget{Kind: "routes", TargetID: "other-target"})
			_, r.Binding.Fence.TargetsDigest, _ = store.CanonicalFenceTargets(r.ProtectedTargets)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			foreign := wire
			tc.alter(&foreign)
			if status := post(foreign, material.controller); status != http.StatusServiceUnavailable {
				t.Fatalf("foreign active fence returned HTTP %d", status)
			}
		})
	}

	window, err := client.BeginSample(t.Context(), scope.Route, scope.SlotTargetID, request)
	if err != nil || !window.NotBefore.Equal(bracket.notBefore) || !window.ExpiresAt.Equal(bracket.expiresAt) {
		t.Fatalf("begin = %+v, %v", window, err)
	}
	at := bracket.notBefore
	finish := wire
	wireWindow := wireNativeSampleWindow(window)
	finish.Action, finish.Window, finish.ObservedAt = finishSample, &wireWindow, at.Format(routeledger.ObservationTimeLayout)
	changed := wireWindow
	changed.ExpiresAt = window.ExpiresAt.Add(time.Nanosecond).Format(routeledger.ObservationTimeLayout)
	finish.Window = &changed
	if status := post(finish, material.controller); status != http.StatusServiceUnavailable || finishes.Load() != 0 {
		t.Fatalf("changed window reached publication: HTTP %d, calls %d", status, finishes.Load())
	}
	finish = wire
	finish.Action, finish.Window, finish.ObservedAt = finishSample, &wireWindow, at.Format(routeledger.ObservationTimeLayout)
	finish.Binding.Fence.Revision++
	if status := post(finish, material.controller); status != http.StatusServiceUnavailable || finishes.Load() != 0 {
		t.Fatalf("changed finish fence reached publication: HTTP %d, calls %d", status, finishes.Load())
	}
	selectOther.Store(true)
	if _, err := client.FinishSample(t.Context(), scope.Route, scope.SlotTargetID, request, window, at); err != routeledger.ErrUnavailable ||
		finishes.Load() != 0 {
		t.Fatalf("another reconciler finished the first one's window: %v, calls %d", err, finishes.Load())
	}
	selectOther.Store(false)
	if result, err := client.FinishSample(t.Context(), scope.Route, scope.SlotTargetID, request, window, at); err != nil ||
		result.SnapshotID != "native-snapshot" || !result.Selection.ObservedAt.Equal(at) ||
		!slices.Equal(result.Selection.InstanceIDs, bracket.instanceIDs) {
		t.Fatalf("finish = %+v, %v", result, err)
	}
	if _, err := client.FinishSample(t.Context(), scope.Route, scope.SlotTargetID, request, window, at); err != routeledger.ErrUnavailable ||
		finishes.Load() != 1 {
		t.Fatalf("window replay reached publication: %v, calls %d", err, finishes.Load())
	}
}

func TestNativeSampleWindowRejectsExpiryAndConsumesFailedPublishReceipt(t *testing.T) {
	scope, request := nativeSampleFixture()
	bracket := nativeBracketFixture(scope, request)
	client := NativeSampleClient{scope: scope}
	wire := client.request(scope.Route, scope.SlotTargetID, request)
	wire.Action = beginSample
	if !wire.validate() {
		t.Fatal("invalid fixture request")
	}
	var finishes atomic.Int32
	bracket.finish = func(_ context.Context, at time.Time) (workloadobservation.SnapshotReceipt, error) {
		finishes.Add(1)
		receipt := nativeReceiptFixture(scope, request, at)
		receipt.InstanceIDs = []string{"foreign-pod"}
		return receipt, nil
	}
	handler := &nativeObservationReconciler{windows: make(map[string]*nativeSampleEntry),
		begin: func(context.Context) (nativeSampleBracket, error) { return bracket, nil }}
	reply, err := handler.openWindow(t.Context(), wire)
	if err != nil {
		t.Fatal(err)
	}
	finish := wire
	finish.Action, finish.Window, finish.ObservedAt = finishSample, &reply.Window, bracket.notBefore.Format(routeledger.ObservationTimeLayout)
	if _, err := handler.finishWindow(t.Context(), finish); err != routeledger.ErrUnavailable || finishes.Load() != 1 {
		t.Fatalf("mismatched receipt accepted: %v, calls %d", err, finishes.Load())
	}
	if _, err := handler.finishWindow(t.Context(), finish); err != routeledger.ErrUnavailable || finishes.Load() != 1 {
		t.Fatalf("mismatched receipt left a replayable window: %v, calls %d", err, finishes.Load())
	}

	expired := bracket
	expired.notBefore = bracket.notBefore.Add(-workloadobservation.SnapshotWindowLifetime)
	expired.expiresAt = bracket.expiresAt.Add(-workloadobservation.SnapshotWindowLifetime)
	wireWindow := wireNativeSampleWindow(rolloutsampler.Window{ID: "expired", NotBefore: expired.notBefore, ExpiresAt: expired.expiresAt})
	handler.windows[wireWindow.ID] = &nativeSampleEntry{request: wire, window: wireWindow, bracket: expired}
	finish.Window = &wireWindow
	finish.ObservedAt = expired.notBefore.Format(routeledger.ObservationTimeLayout)
	if _, err := handler.finishWindow(t.Context(), finish); err != routeledger.ErrUnavailable || finishes.Load() != 1 {
		t.Fatalf("expired window reached publication: %v, calls %d", err, finishes.Load())
	}
}

func TestNativeSampleClientChecksTypedWindowAndObservationReplies(t *testing.T) {
	scope, request := nativeSampleFixture()
	bracket := nativeBracketFixture(scope, request)
	at := bracket.notBefore
	window := rolloutsampler.Window{ID: "window", NotBefore: at, ExpiresAt: bracket.expiresAt}
	material := testCredentials(t)
	base := nativeSampleResponse{Version: wireVersion, Binding: (&NativeSampleClient{scope: scope}).request(scope.Route, scope.SlotTargetID, request).Binding,
		Window: wireNativeSampleWindow(window)}
	for _, tc := range []struct {
		name   string
		finish bool
		alter  func(*nativeSampleResponse)
	}{
		{"bound sampler clock", false, func(r *nativeSampleResponse) {
			r.Window.ExpiresAt = at.Add(rolloutsampler.WindowLifetime).Format(routeledger.ObservationTimeLayout)
		}},
		{"wrong evidence target", false, func(r *nativeSampleResponse) { r.Binding.EvidenceTargetID = "foreign-evidence" }},
		{"begin carrying claimed facts", false, func(r *nativeSampleResponse) { r.InstanceIDs = []string{"pod"} }},
		{"wrong window", true, func(r *nativeSampleResponse) { r.Window.ID = "foreign-window" }},
		{"wrong point", true, func(r *nativeSampleResponse) {
			r.ObservedAt = at.Add(-time.Millisecond).Format(routeledger.ObservationTimeLayout)
		}},
		{"wrong exact generation", true, func(r *nativeSampleResponse) { r.Binding.Fence.Generation-- }},
		{"duplicate Pod UID", true, func(r *nativeSampleResponse) { r.InstanceIDs = []string{"pod", "pod"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reply := base
			if tc.finish {
				reply.ObservedAt, reply.SnapshotID, reply.InstanceIDs = at.Format(routeledger.ObservationTimeLayout), "native-snapshot", []string{"pod"}
			}
			tc.alter(&reply)
			server := material.serve(t, material.observer, jsonReply(t, reply), 0)
			client, err := NewNativeSampleClient(material.config(server, observerPeer, material.controller), scope)
			if err != nil {
				t.Fatal(err)
			}
			if tc.finish {
				_, err = client.FinishSample(t.Context(), scope.Route, scope.SlotTargetID, request, window, at)
			} else {
				_, err = client.BeginSample(t.Context(), scope.Route, scope.SlotTargetID, request)
			}
			if err != routeledger.ErrUnavailable {
				t.Fatalf("client accepted inexact native reply: %v", err)
			}
		})
	}
}

func nativeSampleFixture() (NativeSampleScope, rolloutsampler.Request) {
	route, edit := testEdit()
	scope := NativeSampleScope{Route: route, SlotTargetID: edit.Slot.TargetID, EvidenceTargetID: "native-evidence",
		ComponentID: "web", ControllerID: edit.Fence.ControllerID}
	targets, digest, _ := store.CanonicalFenceTargets([]store.FenceTarget{
		{Kind: "routes", TargetID: route.TargetID},
		{Kind: "workloads", TargetID: scope.SlotTargetID},
		{Kind: "workloads", TargetID: scope.EvidenceTargetID},
	})
	edit.Fence.TargetsDigest = digest
	return scope, rolloutsampler.Request{Fence: edit.Fence, ProtectedTargets: targets, Replicas: 2}
}

func nativeBracketFixture(scope NativeSampleScope, request rolloutsampler.Request) nativeSampleBracket {
	at := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Millisecond)
	return nativeSampleBracket{scope: statusevidence.Scope{Address: scope.Route.Address,
		AssignmentGeneration: request.Fence.Generation, SpecRevision: request.Fence.Revision, ProtectedTargetsDigest: request.Fence.TargetsDigest},
		notBefore: at, expiresAt: at.Add(workloadobservation.SnapshotWindowLifetime - 271*time.Microsecond), instanceIDs: []string{"pod"}}
}

func nativeReceiptFixture(scope NativeSampleScope, request rolloutsampler.Request, at time.Time) workloadobservation.SnapshotReceipt {
	return workloadobservation.SnapshotReceipt{SnapshotID: "native-snapshot", ObservedAt: at, InstallationID: scope.Route.InstallationID,
		TargetID: scope.EvidenceTargetID, ComponentID: scope.ComponentID, AssignmentGeneration: request.Fence.Generation,
		SpecRevision: request.Fence.Revision, InstanceIDs: []string{"pod"}}
}
