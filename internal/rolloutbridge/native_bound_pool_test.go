// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
)

type nativeBoundPoolTestSampler struct {
	begin  func(context.Context, routeledger.Scope, string, rolloutsampler.Request) (rolloutsampler.Window, error)
	finish func(context.Context, routeledger.Scope, string, rolloutsampler.Request, rolloutsampler.Window, time.Time) (rolloutsampler.Observation, error)
	source string
}

func (s nativeBoundPoolTestSampler) BeginSample(ctx context.Context, scope routeledger.Scope, target string,
	request rolloutsampler.Request) (rolloutsampler.Window, error) {
	return s.begin(ctx, scope, target, request)
}

func (s nativeBoundPoolTestSampler) FinishSample(ctx context.Context, scope routeledger.Scope, target string,
	request rolloutsampler.Request, window rolloutsampler.Window, at time.Time) (rolloutsampler.Observation, error) {
	return s.finish(ctx, scope, target, request, window, at)
}

func (s nativeBoundPoolTestSampler) FinishSampleFrom(ctx context.Context, scope routeledger.Scope, target string,
	request rolloutsampler.Request, window rolloutsampler.Window, at time.Time, sourceID string) (rolloutsampler.Observation, error) {
	if sourceID != s.source {
		return rolloutsampler.Observation{}, routeledger.ErrUnavailable
	}
	return s.finish(ctx, scope, target, request, window, at)
}

func TestNativeBoundPoolSampleRequiresTwoReceiptsForOnePoint(t *testing.T) {
	for _, test := range []struct {
		name           string
		nativeReady    []string
		expired        bool
		duplicate      bool
		valid          bool
		wantOperations []string
	}{
		{"paired", []string{"pod-a", "pod-b"}, false, false, true,
			[]string{"bound-begin", "native-begin", "native-finish", "bound-finish"}},
		{"expired native", []string{"pod-a", "pod-b"}, true, false, false, []string{"bound-begin", "native-begin"}},
		{"different ready set", []string{"pod-a", "pod-c"}, false, false, false,
			[]string{"bound-begin", "native-begin", "native-finish", "bound-finish"}},
		{"reused receipt", []string{"pod-a", "pod-b"}, false, true, false,
			[]string{"bound-begin", "native-begin", "native-finish", "bound-finish"}},
		{"invalid native ready set", []string{"pod-a", "pod-a"}, false, false, false,
			[]string{"bound-begin", "native-begin", "native-finish"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, input := newCoordinatedSampleFixture(t)
			ready := []string{"pod-a", "pod-b"}
			begin := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Millisecond)
			boundWindow := rolloutsampler.Window{ID: "bound-window", NotBefore: begin, ExpiresAt: begin.Add(rolloutsampler.WindowLifetime)}
			nativeWindow := rolloutsampler.Window{ID: "native-window", NotBefore: begin.Add(time.Millisecond),
				ExpiresAt: begin.Add(rolloutsampler.WindowLifetime - time.Nanosecond)}
			if test.expired {
				nativeWindow.ExpiresAt = begin
			}
			var operations []string
			var point time.Time
			checkRequest := func(scope routeledger.Scope, target string, request rolloutsampler.Request) {
				if scope != input.Scope || target != input.WorkloadTargetID || request.Fence != input.Sampling.Fence ||
					request.Replicas != input.Sampling.Replicas || !slices.Equal(request.ProtectedTargets, input.Sampling.ProtectedTargets) {
					t.Fatal("an attester received a different physical scope or fence")
				}
			}
			attester := func(owner string, window rolloutsampler.Window, receipt string, ids []string) nativeBoundPoolTestSampler {
				return nativeBoundPoolTestSampler{
					begin: func(_ context.Context, scope routeledger.Scope, target string, request rolloutsampler.Request) (rolloutsampler.Window, error) {
						checkRequest(scope, target, request)
						operations = append(operations, owner+"-begin")
						return window, nil
					},
					finish: func(_ context.Context, scope routeledger.Scope, target string, request rolloutsampler.Request,
						got rolloutsampler.Window, at time.Time) (rolloutsampler.Observation, error) {
						checkRequest(scope, target, request)
						operations = append(operations, owner+"-finish")
						if got != window || !wholeMillisecond(at) || at.Before(nativeWindow.NotBefore) || !at.Before(nativeWindow.ExpiresAt) {
							t.Fatal("an attester received a window or point outside the common interval")
						}
						if owner == "native" {
							point = at
						} else if !at.Equal(point) {
							t.Fatal("the two attestations did not use one point")
						}
						return rolloutsampler.Observation{SnapshotID: receipt,
							Selection: routeledger.PoolSelection{ObservedAt: at, InstanceIDs: ids}}, nil
					},
				}
			}
			nativeReceipt := "native-receipt"
			if test.duplicate {
				nativeReceipt = "bound-receipt"
			}
			bound := attester("bound", boundWindow, "bound-receipt", ready)
			bound.source = nativeReceipt
			sampler, err := NewNativeBoundPoolSampler(bound, attester("native", nativeWindow, nativeReceipt, test.nativeReady))
			if err != nil {
				t.Fatal(err)
			}
			got, err := sampler.Sample(t.Context(), input.Scope, input.WorkloadTargetID, input.Sampling)
			if !slices.Equal(operations, test.wantOperations) {
				t.Fatalf("sampling order = %v", operations)
			}
			if test.valid {
				if err != nil || got.SnapshotID != "bound-receipt" || !got.Selection.ObservedAt.Equal(point) ||
					!slices.Equal(got.Selection.InstanceIDs, ready) {
					t.Fatalf("bound observation = %+v, %v", got, err)
				}
			} else if !errors.Is(err, routeledger.ErrUnavailable) || got.SnapshotID != "" {
				t.Fatalf("inexact observation remained usable: %+v, %v", got, err)
			}
		})
	}
}

func TestNativeBoundStatusCapturesHTTPSWithinBothWindows(t *testing.T) {
	for _, disjoint := range []bool{false, true} {
		name := "common point"
		if disjoint {
			name = "probe before native bracket"
		}
		t.Run(name, func(t *testing.T) {
			fixture, input := newCoordinatedSampleFixture(t)
			nativeWindow := fixture.window
			nativeWindow.ID = "native-window"
			nativeWindow.NotBefore = nativeWindow.NotBefore.Add(time.Millisecond)
			nativeWindow.ExpiresAt = nativeWindow.ExpiresAt.Add(-time.Millisecond)
			if disjoint {
				nativeWindow.NotBefore = fixture.point.Add(time.Millisecond)
			}
			makeAttester := func(owner, snapshot string, window rolloutsampler.Window) nativeBoundPoolTestSampler {
				return nativeBoundPoolTestSampler{
					begin: func(_ context.Context, scope routeledger.Scope, target string, request rolloutsampler.Request) (rolloutsampler.Window, error) {
						fixture.checkSample(scope, target, request)
						fixture.calls = append(fixture.calls, owner+"-begin")
						return window, nil
					},
					finish: func(_ context.Context, scope routeledger.Scope, target string, request rolloutsampler.Request,
						got rolloutsampler.Window, at time.Time) (rolloutsampler.Observation, error) {
						fixture.checkSample(scope, target, request)
						fixture.calls = append(fixture.calls, owner+"-finish")
						if got != window || !at.Equal(fixture.point) {
							t.Fatalf("unexpected bracket or point for %s", owner)
						}
						return rolloutsampler.Observation{SnapshotID: snapshot,
							Selection: routeledger.PoolSelection{ObservedAt: at, InstanceIDs: []string{"pod-a", "pod-b"}}}, nil
					},
				}
			}
			bound := makeAttester("bound", "bound-receipt", fixture.window)
			bound.source = "native-receipt"
			sampler, err := NewNativeBoundPoolSampler(bound, makeAttester("native", bound.source, nativeWindow))
			if err != nil {
				t.Fatal(err)
			}
			got, err := sampler.ObserveStatus(t.Context(), fixture, input)
			order := []string{"bound-begin", "native-begin", "capture"}
			if !disjoint {
				order = append(order, "native-finish", "bound-finish")
			}
			if !slices.Equal(fixture.calls, order) {
				t.Fatalf("observation order = %v", fixture.calls)
			}
			if disjoint {
				if !errors.Is(err, routeledger.ErrUnavailable) || got.Workload.SnapshotID != "" {
					t.Fatalf("disjoint HTTPS observation was accepted: %+v, %v", got, err)
				}
				return
			}
			if err != nil || !got.ObservedAt.Equal(fixture.point) || got.Workload.SnapshotID != "bound-receipt" ||
				got.Route.Route == nil || len(got.Route.Route.Destinations) != 3 {
				t.Fatalf("observation lost the exact point or draining destinations: %+v, %v", got, err)
			}
		})
	}
}
