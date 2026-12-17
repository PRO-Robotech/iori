// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestWALOwnerConfirmsAfterSameSenderCatchesUp(t *testing.T) {
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	packet := testOwnerPacket(confirmPhase)
	senderStartedAt := time.Now().Add(-time.Minute)
	var reads, samples int
	var confirmedAt time.Time
	handler := mustTestOwner(t, testOwnerConfig(), admissionReaderFunc(func(ctx context.Context, id string) (Admission, error) {
		reads++
		return stableTestAdmission(ctx, id)
	}), streamObserverFunc(func(_ context.Context, a Admission) ([]StreamObservation, error) {
		samples++
		if reads != samples {
			t.Fatalf("sample %d started after %d quorum reads", samples, reads)
		}
		s := testStreamObservation(a)
		s.SenderPID, s.SenderStartedAt = 42, senderStartedAt
		if samples == 1 {
			s.FlushLSN = "A/FFFFFFEF"
		} else {
			s.FlushLSN = packet.InsertLSN
			confirmedAt = s.ObservedAt
		}
		return []StreamObservation{s}, nil
	}))

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, testOwnerRequest(t.Context(), state, testOwnerBody(t, packet)))
	if response.Code != http.StatusOK || samples != 2 || reads != 3 {
		t.Fatalf("Confirm returned %d after %d stream samples and %d quorum reads: %s", response.Code, samples, reads, response.Body)
	}
	var got wireResponse
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.RequestID != packet.RequestID || got.Phase != confirmPhase ||
		got.ObservedAt != confirmedAt.UTC().Format(time.RFC3339Nano) ||
		!got.Flush.proves(testAdmission().approval(), parseLSN(packet.InsertLSN)) {
		t.Fatalf("Confirm did not return the fresh proof for its original boundary: %+v", got)
	}
}

func TestWALOwnerDeniesUnsafeCatchup(t *testing.T) {
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	packet := testOwnerPacket(confirmPhase)
	senderStartedAt := time.Now().Add(-time.Minute)
	for _, tt := range []struct {
		name        string
		quorum      func(Admission) (Admission, error)
		resample    func(StreamObservation) ([]StreamObservation, error)
		wantSamples int
		wantReads   int
	}{
		{"quorum unavailable", func(a Admission) (Admission, error) { return a, errors.New("quorum unavailable") }, nil, 1, 2},
		{"closed admission", func(a Admission) (Admission, error) { a.Revision++; a.Active = false; return a, nil }, nil, 1, 2},
		{"new revision of same grant", func(a Admission) (Admission, error) { a.Revision++; return a, nil }, nil, 1, 2},
		{"sender PID changed", nil, mutateOwnerObservation(func(s *StreamObservation) { s.SenderPID++ }), 2, 2},
		{"sender reused PID", nil, mutateOwnerObservation(func(s *StreamObservation) { s.SenderStartedAt = s.ObservedAt }), 2, 2},
		{"flush regressed", nil, mutateOwnerObservation(func(s *StreamObservation) { s.FlushLSN = "A/FFFFFFEE" }), 2, 2},
		{"receiver changed", nil, mutateOwnerObservation(func(s *StreamObservation) { s.StandbyPeerIdentity = "different" }), 2, 2},
		{"stream unavailable", nil, func(s StreamObservation) ([]StreamObservation, error) {
			return []StreamObservation{s}, errors.New("observer unavailable")
		}, 2, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var reads, samples int
			handler := mustTestOwner(t, testOwnerConfig(), admissionReaderFunc(func(context.Context, string) (Admission, error) {
				reads++
				a := testAdmission()
				if reads == 2 && tt.quorum != nil {
					return tt.quorum(a)
				}
				return a, nil
			}), streamObserverFunc(func(_ context.Context, a Admission) ([]StreamObservation, error) {
				samples++
				s := testStreamObservation(a)
				s.SenderPID, s.SenderStartedAt = 42, senderStartedAt
				if samples == 1 {
					s.FlushLSN = "A/FFFFFFEF"
					return []StreamObservation{s}, nil
				}
				if tt.resample != nil {
					return tt.resample(s)
				}
				return []StreamObservation{s}, nil
			}))
			assertOwnerDenial(t, handler, testOwnerRequest(t.Context(), state, testOwnerBody(t, packet)))
			if samples != tt.wantSamples || reads != tt.wantReads {
				t.Fatalf("Confirm made %d stream samples and %d quorum reads, want %d and %d", samples, reads, tt.wantSamples, tt.wantReads)
			}
		})
	}
}

func TestWALOwnerConfirmsQuietTailAfterEarlyChecks(t *testing.T) {
	offsets := []time.Duration{
		25 * time.Millisecond, 50 * time.Millisecond, 75 * time.Millisecond,
		150 * time.Millisecond, 250 * time.Millisecond, 275 * time.Millisecond,
	}
	for _, tt := range []struct {
		name        string
		flushAfter  time.Duration
		wantSamples int
	}{
		{"flush before 250ms", 190 * time.Millisecond, 5},
		{"flush after 250ms", 260 * time.Millisecond, 6},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := testAdmission()
				initial := testStreamObservation(a)
				initial.SenderPID, initial.SenderStartedAt = 42, time.Now().Add(-time.Minute)
				initial.FlushLSN = "A/FFFFFFEF"
				started := time.Now()
				var reads int
				var samples []time.Duration
				owner := mustTestOwner(t, testOwnerConfig(), admissionReaderFunc(func(context.Context, string) (Admission, error) {
					reads++
					return a, nil
				}), streamObserverFunc(func(context.Context, Admission) ([]StreamObservation, error) {
					elapsed := time.Since(started)
					samples = append(samples, elapsed)
					next := initial
					next.ObservedAt = time.Now()
					if elapsed >= tt.flushAfter {
						next.FlushLSN = "A/FFFFFFF0"
					}
					return []StreamObservation{next}, nil
				})).(*walOwner)
				observed, ok := owner.awaitFlush(t.Context(), a, a, initial, parseLSN("A/FFFFFFF0"))
				if !ok || observed.FlushLSN != "A/FFFFFFF0" {
					t.Fatalf("Confirm rejected the same sender after the tail was flushed: %+v", observed)
				}
				want := offsets[:tt.wantSamples]
				if reads != len(want) || !slices.Equal(samples, want) {
					t.Fatalf("Confirm made %d quorum reads and samples at %v, want %d reads and samples at %v", reads, samples, len(want), want)
				}
			})
		})
	}
}

func TestWALOwnerRechecksQuorumAfterCatchup(t *testing.T) {
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	packet := testOwnerPacket(confirmPhase)
	senderStartedAt := time.Now().Add(-time.Minute)
	var reads, samples int
	handler := mustTestOwner(t, testOwnerConfig(), admissionReaderFunc(func(context.Context, string) (Admission, error) {
		reads++
		a := testAdmission()
		if reads == 3 {
			a.Revision++
			a.Generation++
		}
		return a, nil
	}), streamObserverFunc(func(_ context.Context, a Admission) ([]StreamObservation, error) {
		samples++
		s := testStreamObservation(a)
		s.SenderPID, s.SenderStartedAt = 42, senderStartedAt
		if samples == 1 {
			s.FlushLSN = "A/FFFFFFEF"
		}
		return []StreamObservation{s}, nil
	}))
	assertOwnerDenial(t, handler, testOwnerRequest(t.Context(), state, testOwnerBody(t, packet)))
	if samples != 2 || reads != 3 {
		t.Fatalf("Confirm made %d stream samples and %d quorum reads, want 2 and 3", samples, reads)
	}
}

func TestWALOwnerCatchupBudgets(t *testing.T) {
	for _, tt := range []struct {
		name        string
		boundary    time.Duration
		flush       string
		stall       string
		wantReads   int
		wantSamples int
	}{
		{"persistent lag", time.Second, "A/FFFFFFEF", "", 6, 6},
		{"caller deadline before first recheck", 12 * time.Millisecond, "A/FFFFFFEF", "", 0, 0},
		{"caller deadline before late rechecks", 120 * time.Millisecond, "A/FFFFFFEF", "", 3, 3},
		{"caller deadline before last recheck", 265 * time.Millisecond, "A/FFFFFFEF", "", 5, 5},
		{"invalid initial flush", time.Second, "wrong", "", 0, 0},
		{"quorum returned after catchup deadline", time.Second, "A/FFFFFFEF", "quorum", 1, 0},
		{"stream returned after catchup deadline", time.Second, "A/FFFFFFEF", "observer", 1, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := testAdmission()
				s := testStreamObservation(a)
				s.SenderPID, s.SenderStartedAt = 42, time.Now().Add(-time.Minute)
				s.FlushLSN = tt.flush
				var reads, samples int
				owner := mustTestOwner(t, testOwnerConfig(), admissionReaderFunc(func(ctx context.Context, _ string) (Admission, error) {
					reads++
					if tt.stall == "quorum" {
						<-ctx.Done()
					}
					return a, nil
				}), streamObserverFunc(func(ctx context.Context, _ Admission) ([]StreamObservation, error) {
					samples++
					next := s
					if tt.stall == "observer" {
						<-ctx.Done()
						next.FlushLSN = "A/FFFFFFF0"
					}
					next.ObservedAt = time.Now()
					return []StreamObservation{next}, nil
				})).(*walOwner)
				ctx, cancel := context.WithTimeout(t.Context(), tt.boundary)
				defer cancel()
				if _, ok := owner.awaitFlush(ctx, a, a, s, parseLSN("A/FFFFFFF0")); ok {
					t.Fatal("catch-up accepted invalid, expired or insufficient evidence")
				}
				if reads != tt.wantReads || samples != tt.wantSamples {
					t.Fatalf("Confirm made %d quorum reads and %d stream samples, want %d and %d", reads, samples, tt.wantReads, tt.wantSamples)
				}
			})
		})
	}
}
