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

	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func TestOrdinarySampleTransportRequiresPinnedPeerFenceAndUnusedWindow(t *testing.T) {
	nativeScope, request := nativeSampleFixture()
	nativeScope.ComponentID = "app"
	request.ProtectedTargets, request.Fence.TargetsDigest, _ = store.CanonicalFenceTargets([]store.FenceTarget{
		{Kind: "workloads", TargetID: nativeScope.EvidenceTargetID},
	})
	pin := OrdinarySamplePin{InstallationID: nativeScope.Route.InstallationID, Address: nativeScope.Route.Address,
		TargetID: nativeScope.EvidenceTargetID, ComponentID: nativeScope.ComponentID}
	bracket := nativeBracketFixture(nativeScope, request)
	var ready atomic.Bool
	var calls atomic.Int32
	bracket.finish = func(ctx context.Context, at time.Time) (workloadobservation.SnapshotReceipt, error) {
		calls.Add(1)
		deadline, ok := ctx.Deadline()
		if !ok || deadline.After(bracket.expiresAt) {
			t.Error("publication can outlive the observation window")
		}
		return nativeReceiptFixture(nativeScope, request, at), nil
	}
	handler, err := newOrdinarySampleHandler(pin, controller, 0, func(context.Context) (nativeSampleBracket, error) {
		if !ready.Load() {
			return nativeSampleBracket{}, workloadobservation.ErrLaunchUnavailable
		}
		return bracket, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	material := testCredentials(t)
	server := material.serve(t, material.observer, handler, 0)
	client, err := NewOrdinarySampleClient(material.config(server, observerPeer, material.controller), pin)
	if err != nil {
		t.Fatal(err)
	}
	post := func(input ordinarySampleRequest, peer tls.Certificate) int {
		t.Helper()
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		return material.postRawWithPeer(t, server, OrdinarySamplePath, tls.VersionTLS13, peer, string(raw))
	}
	begin := ordinarySampleRequest{Version: wireVersion, Binding: ordinaryBinding(pin, bracket.scope)}
	if status := post(begin, material.workload); status != http.StatusForbidden {
		t.Fatalf("foreign peer returned HTTP %d", status)
	}
	foreign := begin
	foreign.Binding.Address.ProjectID = "foreign-project"
	if status := post(foreign, material.controller); status != http.StatusForbidden {
		t.Fatalf("foreign project returned HTTP %d", status)
	}
	if status := post(begin, material.controller); status != http.StatusServiceUnavailable {
		t.Fatalf("workload without a ready instance returned HTTP %d", status)
	}
	if window, err := client.Begin(t.Context(), pin, bracket.scope); err != ErrOrdinaryObservationUnavailable || window.ID != "" {
		t.Fatalf("unready workload returned window %+v, error %v", window, err)
	}
	if _, err := client.Finish(t.Context(), pin, bracket.scope, "unopened-window", bracket.notBefore); err != ErrOrdinaryObservationUnavailable || calls.Load() != 0 {
		t.Fatalf("finish without an open window reached publication, err=%v calls=%d", err, calls.Load())
	}
	ready.Store(true)
	stale := begin
	stale.Binding.Revision++
	if status := post(stale, material.controller); status != http.StatusServiceUnavailable {
		t.Fatalf("requested a different active revision, got HTTP %d", status)
	}
	window, err := client.Begin(t.Context(), pin, bracket.scope)
	if err != nil || !window.NotBefore.Equal(bracket.notBefore) || !window.ExpiresAt.Equal(bracket.expiresAt) {
		t.Fatalf("begin = %+v, %v", window, err)
	}
	at := window.NotBefore
	stale.WindowID, stale.ObservedAt = window.ID, at.Format(routeledger.ObservationTimeLayout)
	if status := post(stale, material.controller); status != http.StatusServiceUnavailable || calls.Load() != 0 {
		t.Fatalf("mismatched finish reached publisher, HTTP %d and %d calls", status, calls.Load())
	}
	got, err := client.Finish(t.Context(), pin, bracket.scope, window.ID, at)
	if err != nil || got.SnapshotID != "native-snapshot" || !got.Selection.ObservedAt.Equal(at) ||
		!slices.Equal(got.Selection.InstanceIDs, bracket.instanceIDs) {
		t.Fatalf("finish = %+v, %v", got, err)
	}
	if _, err := client.Finish(t.Context(), pin, bracket.scope, window.ID, at); err != ErrOrdinaryObservationUnavailable || calls.Load() != 1 {
		t.Fatalf("window replay reached publication, err=%v calls=%d", err, calls.Load())
	}
}
