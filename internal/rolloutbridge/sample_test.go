// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestSamplerTransportPinsControllerFenceAndPhysicalTarget(t *testing.T) {
	scope, edit := testEdit()
	material := testCredentials(t)
	targets := []store.FenceTarget{{Kind: "workloads", TargetID: edit.Slot.TargetID}}
	request := rolloutsampler.Request{Fence: edit.Fence, Replicas: 2, ProtectedTargets: targets}
	var calls atomic.Int32
	handler, err := NewSampleHandler(HandlerConfig{Scope: scope, TargetID: edit.Slot.TargetID, PeerURI: controller},
		testSampler(func(_ context.Context, got rolloutsampler.Request) (rolloutsampler.Observation, error) {
			calls.Add(1)
			if got.Fence != request.Fence || got.Replicas != request.Replicas ||
				len(got.ProtectedTargets) != 1 || got.ProtectedTargets[0] != targets[0] {
				t.Error("sampler received a different fence or target inventory")
			}
			return rolloutsampler.Observation{
				SnapshotID: "slot-snapshot",
				Selection:  routeledger.PoolSelection{ObservedAt: time.Now().UTC().Truncate(time.Millisecond), InstanceIDs: []string{"pod"}},
			}, nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	server := material.serve(t, material.observer, handler, 0)
	client, err := NewSampleClient(material.config(server, observerPeer, material.controller))
	if err != nil {
		t.Fatal(err)
	}
	if result, err := client.Sample(t.Context(), scope, edit.Slot.TargetID, request); err != nil ||
		result.SnapshotID != "slot-snapshot" || !slices.Equal(result.Selection.InstanceIDs, []string{"pod"}) {
		t.Fatalf("sample = %+v, %v", result, err)
	}
	wrongScope := scope
	wrongScope.Address.ProjectID = "another-project"
	if _, err := client.Sample(t.Context(), wrongScope, edit.Slot.TargetID, request); err == nil {
		t.Fatal("accepted another project's scope")
	}
	if _, err := client.Sample(t.Context(), scope, "another-target", request); err == nil {
		t.Fatal("accepted another physical target")
	}
	wrongClient, err := NewSampleClient(material.config(server, observerPeer, material.workload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongClient.Sample(t.Context(), scope, edit.Slot.TargetID, request); err == nil {
		t.Fatal("accepted the workload writer's client certificate")
	}
	if calls.Load() != 1 {
		t.Fatalf("sampler called %d times", calls.Load())
	}
}

func TestSamplerSelectionUsesTheExactRouteObservationTime(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	reply := sampleResponse{ObservedAt: now.Format(routeledger.ObservationTimeLayout)}
	if got := reply.observationTime(); !got.Equal(now) {
		t.Fatalf("canonical route observation decoded as %v", got)
	}
	reply.ObservedAt = strings.Replace(reply.ObservedAt, ".000000000", "", 1)
	if got := reply.observationTime(); !got.IsZero() {
		t.Fatalf("noncanonical route observation was accepted: %v", got)
	}
}

func TestSamplerTransportExchangesOnlyAnExactWindowAndPoint(t *testing.T) {
	scope, edit := testEdit()
	material := testCredentials(t)
	request := rolloutsampler.Request{Fence: edit.Fence, Replicas: 2,
		ProtectedTargets: []store.FenceTarget{{Kind: "workloads", TargetID: edit.Slot.TargetID}}}
	before := time.Now().UTC().Truncate(time.Millisecond).Add(-10 * time.Millisecond)
	window := rolloutsampler.Window{ID: "window-1", NotBefore: before, ExpiresAt: before.Add(rolloutsampler.WindowLifetime)}
	at := before.Add(time.Millisecond)
	var begins, finishes atomic.Int32
	sampler := testWindowSampler{
		testSampler: func(context.Context, rolloutsampler.Request) (rolloutsampler.Observation, error) {
			t.Error("window action used route pool sampling")
			return rolloutsampler.Observation{}, rolloutsampler.ErrUnavailable
		},
		begin: func(_ context.Context, got rolloutsampler.Request) (rolloutsampler.Window, error) {
			begins.Add(1)
			if got.Fence != request.Fence || got.Replicas != request.Replicas {
				t.Error("begin replaced its installed binding")
			}
			return window, nil
		},
		finish: func(_ context.Context, got rolloutsampler.Request, id string, point time.Time) (rolloutsampler.Observation, error) {
			finishes.Add(1)
			if got.Fence != request.Fence || got.Replicas != request.Replicas || id != window.ID || !point.Equal(at) {
				t.Error("finish replaced the selected window or point")
			}
			return rolloutsampler.Observation{SnapshotID: "bound-snapshot", Selection: routeledger.PoolSelection{
				ObservedAt: point, InstanceIDs: []string{"pod"}}}, nil
		},
	}
	handler, err := NewSampleHandler(HandlerConfig{Scope: scope, TargetID: edit.Slot.TargetID, PeerURI: controller}, sampler)
	if err != nil {
		t.Fatal(err)
	}
	server := material.serve(t, material.observer, handler, 0)
	client, err := NewSampleClient(material.config(server, observerPeer, material.controller))
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.BeginSample(t.Context(), scope, edit.Slot.TargetID, request)
	if err != nil || got.ID != window.ID || !got.NotBefore.Equal(window.NotBefore) || !got.ExpiresAt.Equal(window.ExpiresAt) {
		t.Fatalf("begin sample = %+v, %v", got, err)
	}
	if result, err := client.FinishSample(t.Context(), scope, edit.Slot.TargetID, request, got, at); err != nil ||
		result.SnapshotID != "bound-snapshot" || !result.Selection.ObservedAt.Equal(at) ||
		!slices.Equal(result.Selection.InstanceIDs, []string{"pod"}) {
		t.Fatalf("finish sample = %+v, %v", result, err)
	}
	input := wireSample(scope, edit.Slot.TargetID, request)
	input.Action, input.WindowID = beginSample, window.ID
	malformed, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	if code := material.postRawWithPeer(t, server, SamplePath, tls.VersionTLS13, material.controller, string(malformed)); code != http.StatusBadRequest {
		t.Fatalf("begin with a caller window returned HTTP %d", code)
	}
	wrongPeer, err := NewSampleClient(material.config(server, observerPeer, material.workload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongPeer.FinishSample(t.Context(), scope, edit.Slot.TargetID, request, window, at); err == nil {
		t.Fatal("workload writer could use the controller's observation window")
	}
	if begins.Load() != 1 || finishes.Load() != 1 {
		t.Fatalf("unexpected sampler calls: begins %d, finishes %d", begins.Load(), finishes.Load())
	}
	exactSampler := testExactSourceSampler{testWindowSampler: sampler}
	exactHandler, err := NewSampleHandler(HandlerConfig{Scope: scope, TargetID: edit.Slot.TargetID, PeerURI: controller}, exactSampler)
	if err != nil {
		t.Fatal(err)
	}
	exactServer := material.serve(t, material.observer, exactHandler, 0)
	exact, err := NewSampleClient(material.config(exactServer, observerPeer, material.controller))
	if err != nil {
		t.Fatal(err)
	}
	if result, err := exact.FinishSampleFrom(t.Context(), scope, edit.Slot.TargetID, request, window, at, "native-snapshot"); err != nil || result.SnapshotID != "bound-snapshot" || finishes.Load() != 2 {
		t.Fatalf("bound sampler did not receive the exact native ID: %+v, %v", result, err)
	}
	if _, err := exact.FinishSampleFrom(t.Context(), scope, edit.Slot.TargetID, request, window, at, "another-snapshot"); err == nil {
		t.Fatal("bound sampler accepted another native snapshot")
	}

	reply := sampleResponse{Version: wireVersion, Scope: wireScope(scope), Fence: wireFence(edit.Fence), TargetID: edit.Slot.TargetID,
		WindowID: window.ID, ObservedAt: before.Format(routeledger.ObservationTimeLayout), InstanceIDs: []string{"pod"}, SnapshotID: "unbound"}
	wrongTimeServer := material.serve(t, material.observer, jsonReply(t, reply), 0)
	wrongTime, err := NewSampleClient(material.config(wrongTimeServer, observerPeer, material.controller))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongTime.FinishSample(t.Context(), scope, edit.Slot.TargetID, request, window, at); err == nil {
		t.Fatal("accepted a different observation point from an authenticated peer")
	}
	reply.ObservedAt = at.Format(routeledger.ObservationTimeLayout)
	reply.SourceSnapshotID = "another-snapshot"
	wrongSourceServer := material.serve(t, material.observer, jsonReply(t, reply), 0)
	wrongSource, err := NewSampleClient(material.config(wrongSourceServer, observerPeer, material.controller))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongSource.FinishSampleFrom(t.Context(), scope, edit.Slot.TargetID, request, window, at, "native-snapshot"); err == nil {
		t.Fatal("accepted another source ID from an authenticated peer")
	}
}

func TestSampleResponseRequiresBoundedCanonicalReadyIDs(t *testing.T) {
	scope, edit := testEdit()
	at := time.Now().UTC().Truncate(time.Millisecond).Format(routeledger.ObservationTimeLayout)
	input := wireSample(scope, edit.Slot.TargetID, rolloutsampler.Request{Fence: edit.Fence, Replicas: 2,
		ProtectedTargets: []store.FenceTarget{{Kind: "workloads", TargetID: edit.Slot.TargetID}}})
	for _, test := range []struct {
		name   string
		action string
		ids    []string
		valid  bool
	}{
		{"partial status", finishSample, []string{"pod-a"}, true},
		{"full status", finishSample, []string{"pod-a", "pod-b"}, true},
		{"zero ready", finishSample, nil, false},
		{"excess ready", finishSample, []string{"pod-a", "pod-b", "pod-c"}, false},
		{"duplicate ready", finishSample, []string{"pod-a", "pod-a"}, false},
		{"unsorted ready", finishSample, []string{"pod-b", "pod-a"}, false},
		{"invalid ready ID", finishSample, []string{""}, false},
		{"partial immediate sample", "", []string{"pod-a"}, true},
		{"full immediate sample", "", []string{"pod-a", "pod-b"}, true},
		{"zero ready immediate sample", "", nil, false},
		{"excess ready immediate sample", "", []string{"pod-a", "pod-b", "pod-c"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := input
			request.Action = test.action
			if test.action == finishSample {
				request.WindowID, request.ObservedAt = "window", at
			}
			reply := sampleResponse{Version: wireVersion, Scope: request.Scope, Fence: request.Fence, TargetID: request.TargetID,
				WindowID: request.WindowID, ObservedAt: at, SnapshotID: "snapshot", InstanceIDs: test.ids}
			if got := request.matches(reply); got != test.valid {
				t.Fatalf("accepted IDs %v = %v, want %v", test.ids, got, test.valid)
			}
		})
	}
}

type testSampler func(context.Context, rolloutsampler.Request) (rolloutsampler.Observation, error)

func (s testSampler) Sample(ctx context.Context, request rolloutsampler.Request) (rolloutsampler.Observation, error) {
	return s(ctx, request)
}

func (testSampler) BeginSample(context.Context, rolloutsampler.Request) (rolloutsampler.Window, error) {
	return rolloutsampler.Window{}, rolloutsampler.ErrUnavailable
}

func (testSampler) FinishSample(context.Context, rolloutsampler.Request, string, time.Time) (rolloutsampler.Observation, error) {
	return rolloutsampler.Observation{}, rolloutsampler.ErrUnavailable
}

type testWindowSampler struct {
	testSampler
	begin  func(context.Context, rolloutsampler.Request) (rolloutsampler.Window, error)
	finish func(context.Context, rolloutsampler.Request, string, time.Time) (rolloutsampler.Observation, error)
}

func (s testWindowSampler) BeginSample(ctx context.Context, request rolloutsampler.Request) (rolloutsampler.Window, error) {
	return s.begin(ctx, request)
}

func (s testWindowSampler) FinishSample(ctx context.Context, request rolloutsampler.Request, id string, at time.Time) (rolloutsampler.Observation, error) {
	return s.finish(ctx, request, id, at)
}

type testExactSourceSampler struct{ testWindowSampler }

func (s testExactSourceSampler) FinishSampleFrom(ctx context.Context, request rolloutsampler.Request, id string,
	at time.Time, sourceID string) (rolloutsampler.Observation, error) {
	if sourceID != "native-snapshot" {
		return rolloutsampler.Observation{}, rolloutsampler.ErrUnavailable
	}
	return s.FinishSample(ctx, request, id, at)
}
