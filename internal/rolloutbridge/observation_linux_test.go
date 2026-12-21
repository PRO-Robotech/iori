// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
)

var observationTestPin = [32]byte{1}

func startObservationQueue(t *testing.T, handle controlpull.Handler) *controlpull.Queue {
	t.Helper()
	// Keep the fixture path within Linux's Unix socket path limit.
	dir, err := os.MkdirTemp("", "iori-observe-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ctx, cancel := context.WithCancel(t.Context())
	socket := filepath.Join(dir, "control", "out")
	queue, err := controlpull.Listen(ctx, socket)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	var done chan error
	if handle != nil {
		done = make(chan error, 1)
		go func() { done <- controlpull.Run(ctx, socket, 2, handle) }()
	}
	t.Cleanup(func() {
		cancel()
		if err := queue.Close(); err != nil {
			t.Error(err)
		}
		if done != nil {
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		}
	})
	return queue
}

func startSlotObservationAPI(t *testing.T, scope NativeSampleScope, sampler slotSampler) http.Handler {
	t.Helper()
	worker, err := NewSlotObservationReconciler(scope, observationTestPin, sampler)
	if err != nil {
		t.Fatal(err)
	}
	api, err := NewObservationAPI(scope, controller, 0, false, observationTestPin, startObservationQueue(t, worker))
	if err != nil {
		t.Fatal(err)
	}
	return api
}

func TestObservationAPIRejectsAResultFromADifferentJob(t *testing.T) {
	scope, request := nativeSampleFixture()
	material := testCredentials(t)
	for _, name := range []string{"mode", "action", "nonce", "pin", "scope digest", "deadline", "response fence", "mixed result"} {
		t.Run(name, func(t *testing.T) {
			worker, err := NewSlotObservationReconciler(scope, observationTestPin, testSampler(successfulSlotObservation))
			if err != nil {
				t.Fatal(err)
			}
			tasks := startObservationQueue(t, func(ctx context.Context, raw []byte, confirm controlpull.Confirm) ([]byte, error) {
				reply, err := worker(ctx, raw, confirm)
				if err != nil {
					return nil, err
				}
				var result observationResult[sampleResponse]
				if !decodeWire(reply, &result) {
					t.Error("fixture received invalid controller result")
					return nil, controlpull.ErrUnavailable
				}
				switch name {
				case "mode":
					result.Binding.Mode = nativeObservation
				case "action":
					result.Binding.Action = finishSample
				case "nonce":
					result.Binding.Nonce = uuid.NewString()
				case "pin":
					result.Binding.ProfilePin[0]++
				case "scope digest":
					result.Binding.RequestDigest[0]++
				case "deadline":
					result.Binding.Deadline--
				case "response fence":
					result.Result.Fence.Revision++
				case "mixed result":
					result.Invalid = true
				}
				return json.Marshal(result)
			})
			api, err := NewObservationAPI(scope, controller, 0, false, observationTestPin, tasks)
			if err != nil {
				t.Fatal(err)
			}
			server := material.serve(t, material.observer, api, 0)
			client, err := NewSampleClient(material.config(server, observerPeer, material.controller))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.Sample(t.Context(), scope.Route, scope.SlotTargetID, request); err != routeledger.ErrUnavailable {
				t.Fatalf("accepted mismatched result: %v", err)
			}
		})
	}
}

func TestObservationReconcilerIndependentlyChecksReceivedJob(t *testing.T) {
	scope, request := nativeSampleFixture()
	var samples atomic.Int32
	worker, err := NewSlotObservationReconciler(scope, observationTestPin, testSampler(func(ctx context.Context, request rolloutsampler.Request) (rolloutsampler.Observation, error) {
		samples.Add(1)
		return successfulSlotObservation(ctx, request)
	}))
	if err != nil {
		t.Fatal(err)
	}
	tasks := startObservationQueue(t, worker)
	op := slotObservationOperation(scope, observationTestPin)
	for _, name := range []string{"mode", "action", "nonce", "pin", "expired deadline", "extended deadline", "changed request", "wrong controller", "wrong target", "wrong inventory", "wrong profile", "valid"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			input := wireSample(scope.Route, scope.SlotTargetID, request)
			sender := op
			switch name {
			case "wrong controller":
				input.Fence.ControllerID = "other-controller"
			case "wrong target":
				input.TargetID = "other-slot"
			case "wrong inventory":
				input.ProtectedTargets = input.ProtectedTargets[:1]
			case "wrong profile":
				sender.scope.ComponentID = "other-component"
			}
			task, err := sender.newTask(ctx, immediateSample, input)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "mode":
				task.Binding.Mode = nativeObservation
			case "action":
				task.Binding.Action = beginSample
			case "nonce":
				task.Binding.Nonce = "bad-nonce"
			case "pin":
				task.Binding.ProfilePin[0]++
			case "expired deadline":
				task.Binding.Deadline = decimal(time.Now().Add(-time.Second).UnixNano())
			case "extended deadline":
				task.Binding.Deadline++
			case "changed request":
				task.Request.Replicas++
			}
			raw, err := json.Marshal(task)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tasks.Exchange(ctx, raw, nil)
			if (err == nil) != (name == "valid") {
				t.Fatalf("result error %v", err)
			}
		})
	}
	if samples.Load() != 1 {
		t.Fatalf("unexpected sampler calls: %d", samples.Load())
	}
}

func TestObservationAPIRequiresAWorker(t *testing.T) {
	scope, request := nativeSampleFixture()
	tasks := startObservationQueue(t, nil)
	api, err := NewObservationAPI(scope, controller, 25*time.Millisecond, false, observationTestPin, tasks)
	if err != nil {
		t.Fatal(err)
	}
	material := testCredentials(t)
	server := material.serve(t, material.observer, api, 0)
	client, err := NewSampleClient(material.config(server, observerPeer, material.controller))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sample(t.Context(), scope.Route, scope.SlotTargetID, request); err != routeledger.ErrUnavailable {
		t.Fatalf("sample without worker = %v", err)
	}
}

func successfulSlotObservation(context.Context, rolloutsampler.Request) (rolloutsampler.Observation, error) {
	return rolloutsampler.Observation{
		SnapshotID: "slot-snapshot",
		Selection:  routeledger.PoolSelection{ObservedAt: time.Now().UTC().Truncate(time.Millisecond), InstanceIDs: []string{"pod"}},
	}, nil
}
