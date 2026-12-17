// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package guardtiming

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"
)

func TestGuardTimingRecordAndFullQueue(t *testing.T) {
	type secretKey struct{}
	ctx, cancel := context.WithTimeout(context.WithValue(t.Context(), secretKey{}, "test bearer"), 3*time.Second)
	defer cancel()
	var disabled *Sink
	if unchanged, timing := disabled.Start(ctx); unchanged != ctx || timing != nil {
		t.Fatal("disabled timing changed the request context")
	}
	// Deliberately leave the writer stopped to exercise a full queue.
	sink := &Sink{queue: make(chan sample, 1)}
	guard, timing := sink.Start(ctx)
	Enter(guard, Authenticate)
	Enter(guard, Proof)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		timing.Finish(Denied)
		_, dropped := sink.Start(ctx)
		dropped.Finish(Unavailable)
	}()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("busy timing writer blocked a Guard request")
	}
	if sink.dropped.Load() != 1 {
		t.Fatal("a sample lost to queue capacity was not counted")
	}
	var output bytes.Buffer
	var row sample
	select {
	case row = <-sink.queue:
	default:
		t.Fatal("completed sample was not queued")
	}
	row.log(slog.New(slog.NewJSONHandler(&output, nil)))
	var fields map[string]any
	if err := json.Unmarshal(output.Bytes(), &fields); err != nil {
		t.Fatal(err)
	}
	if fields["level"] != "INFO" || fields["msg"] != "Iori workload Guard timing" || fields["outcome"] != "denied" || fields["phase"] != "proof" {
		t.Fatal("unexpected Guard timing category")
	}
	numeric := []string{"finished_unix_ns", "elapsed_us", "remaining_at_start_us", "remaining_us", "log_delay_us",
		"request_us", "authenticate_us", "proof_us"}
	for _, name := range numeric {
		if value, ok := fields[name].(float64); !ok || value < 0 || (name != "finished_unix_ns" && value > 60_000_000) {
			t.Fatalf("invalid timing field %s", name)
		}
	}
	if len(fields) != len(numeric)+5 || fields["time"] == nil {
		t.Fatal("unexpected extra Guard timing field")
	}
}

func TestNativeGuardSeparatesObservationFromClosingAuthentication(t *testing.T) {
	sink := &Sink{queue: make(chan sample, 1)}
	ctx, timer := sink.Start(t.Context())
	opening, done := context.WithTimeout(ctx, 2*time.Second)
	defer done()
	Enter(opening, OpeningAuthentication)
	Enter(opening, OpeningProof)
	observe, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	Enter(observe, NativeObservation)
	closing, finish := context.WithTimeout(ctx, 3*time.Second)
	defer finish()
	phases := []Phase{Challenge, VerifyChallenge, Authenticate, Proof, LiveCredential, Observation, Consume, CredentialHandoff, OpenBao, Response}
	for _, phase := range phases {
		Enter(closing, phase)
	}
	timer.Finish(OK)
	result := <-sink.queue
	for _, phase := range append([]Phase{OpeningAuthentication, OpeningProof, NativeObservation}, phases...) {
		if result.observed&(1<<phase) == 0 {
			t.Errorf("missing phase %s", phaseNames[phase])
		}
	}
	if result.initialBudget <= 0 || result.initialBudget > 2*time.Second || result.finalBudget <= result.initialBudget || result.finalBudget > 3*time.Second {
		t.Error("timing record mixed opening, observation and closing deadlines")
	}
}
