// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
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
	request := rolloutsampler.Request{Fence: edit.Fence, Replicas: 1, ProtectedTargets: targets}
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
	if result, err := client.Sample(t.Context(), scope, edit.Slot.TargetID, request); err != nil || result.SnapshotID != "slot-snapshot" {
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

type testSampler func(context.Context, rolloutsampler.Request) (rolloutsampler.Observation, error)

func (s testSampler) Sample(ctx context.Context, request rolloutsampler.Request) (rolloutsampler.Observation, error) {
	return s(ctx, request)
}
