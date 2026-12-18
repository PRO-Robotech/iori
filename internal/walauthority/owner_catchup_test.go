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

func TestWALKindOwnerCatchup(t *testing.T) {
	const (
		firstLate = 425 * time.Millisecond
		lastLate  = 650 * time.Millisecond
	)
	offsets := []time.Duration{
		0, 25 * time.Millisecond, 50 * time.Millisecond, 75 * time.Millisecond,
		150 * time.Millisecond, 250 * time.Millisecond, 275 * time.Millisecond, firstLate, lastLate,
	}
	for _, tt := range []struct {
		name         string
		flushAfter   time.Duration
		callerBudget time.Duration
		alterAt      time.Duration
		alterGrantOn int
		alterGrant   func(Admission) (Admission, error)
		alterSample  func(context.Context, *StreamObservation)
		sampleErr    error
		wantSamples  int
		wantElapsed  time.Duration
		wantProof    bool
	}{
		{
			name: "flush before first late check", flushAfter: 400 * time.Millisecond,
			wantSamples: 8, wantElapsed: firstLate, wantProof: true,
		},
		{
			name: "flush before last late check", flushAfter: 600 * time.Millisecond,
			wantSamples: 9, wantElapsed: lastLate, wantProof: true,
		},
		{
			name: "last observation uses remaining budget", alterAt: lastLate,
			wantSamples: 9, wantElapsed: 740 * time.Millisecond, wantProof: true,
			alterSample: func(_ context.Context, s *StreamObservation) {
				time.Sleep(90 * time.Millisecond)
				s.ObservedAt = time.Now()
				s.FlushLSN = "A/FFFFFFF0"
			},
		},
		{
			name: "changed grant", alterGrantOn: 8, wantSamples: 7, wantElapsed: firstLate,
			alterGrant: func(a Admission) (Admission, error) {
				a.Revision++
				a.Generation++
				return a, nil
			},
		},
		{
			name: "unavailable grant", alterGrantOn: 8, wantSamples: 7, wantElapsed: firstLate,
			alterGrant: func(Admission) (Admission, error) { return Admission{}, errors.New("quorum unavailable") },
		},
		{
			name: "grant changed after last flush proof", flushAfter: 600 * time.Millisecond,
			alterGrantOn: 10, wantSamples: 9, wantElapsed: lastLate,
			alterGrant: func(a Admission) (Admission, error) {
				a.Revision++
				return a, nil
			},
		},
		{
			name: "late observer returned a proof with an error", flushAfter: firstLate, alterAt: firstLate,
			sampleErr: errors.New("observer unavailable"), wantSamples: 8, wantElapsed: firstLate,
		},
		{
			name: "flush regressed", alterAt: firstLate, wantSamples: 8, wantElapsed: firstLate,
			alterSample: func(_ context.Context, s *StreamObservation) { s.FlushLSN = "A/FFFFFFEE" },
		},
		{
			name: "sender incarnation changed", alterAt: firstLate, wantSamples: 8, wantElapsed: firstLate,
			alterSample: func(_ context.Context, s *StreamObservation) { s.SenderStartedAt = s.ObservedAt },
		},
		{
			name: "serving address changed", alterAt: firstLate, wantSamples: 8, wantElapsed: firstLate,
			alterSample: func(_ context.Context, s *StreamObservation) { s.Primary.ServerAddress = "10.1.2.5" },
		},
		{name: "persistent lag", wantSamples: 9, wantElapsed: lastLate},
		{
			name: "caller deadline before last check", callerBudget: 550 * time.Millisecond,
			wantSamples: 8, wantElapsed: 550 * time.Millisecond,
		},
		{
			name: "observation returned at catchup deadline", alterAt: lastLate, wantSamples: 9, wantElapsed: 750 * time.Millisecond,
			alterSample: func(ctx context.Context, s *StreamObservation) {
				<-ctx.Done()
				s.ObservedAt = time.Now()
				s.FlushLSN = "A/FFFFFFF0"
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := kindAddressRefreshTestAdmission()
				config := testOwnerConfig()
				config.Profile = a.Profile
				packet := testOwnerPacket(confirmPhase)
				packet.Primary.ServerAddress, packet.StandbyChannel = refreshedKindPrimaryAddress, a.Standby.Channel
				started := time.Now()
				var reads, samples []time.Duration
				reader := admissionReaderFunc(func(context.Context, string) (Admission, error) {
					elapsed := time.Since(started)
					reads = append(reads, elapsed)
					if len(reads) == tt.alterGrantOn {
						return tt.alterGrant(a)
					}
					return a, nil
				})
				sampleStream := func(ctx context.Context, current Admission) ([]StreamObservation, error) {
					elapsed := time.Since(started)
					samples = append(samples, elapsed)
					if len(reads) != len(samples) || reads[len(reads)-1] != elapsed {
						t.Fatalf("samples at %v lack matching quorum reads before each observation, got %v", samples, reads)
					}
					if current.Primary.ServerAddress != packet.Primary.ServerAddress {
						t.Fatalf("checked address %q, want %q", current.Primary.ServerAddress, packet.Primary.ServerAddress)
					}
					s := testStreamObservation(current)
					s.SenderPID, s.SenderStartedAt = 42, started.Add(-time.Minute)
					s.FlushLSN = "A/FFFFFFEF"
					if elapsed == 0 {
						s.FlushLSN = "A/FFFFFFE0"
					}
					if tt.flushAfter > 0 && elapsed >= tt.flushAfter {
						s.FlushLSN = packet.InsertLSN
					}
					if elapsed == tt.alterAt {
						if tt.alterSample != nil {
							tt.alterSample(ctx, &s)
						}
						return []StreamObservation{s}, tt.sampleErr
					}
					return []StreamObservation{s}, nil
				}
				observer := kindAddressRefreshTestObserver{enabled: true, streamObserverFunc: sampleStream}
				owner := mustTestOwner(t, config, reader, observer).(*walOwner)
				callerBudget := tt.callerBudget
				if callerBudget == 0 {
					callerBudget = time.Second
				}
				ctx, cancel := context.WithTimeout(t.Context(), callerBudget)
				defer cancel()
				reply, ok := owner.verify(ctx, packet)
				if elapsed := time.Since(started); ok != tt.wantProof || elapsed != tt.wantElapsed {
					t.Fatalf("Confirm accepted=%t at %v, want accepted=%t at %v", ok, elapsed, tt.wantProof, tt.wantElapsed)
				}
				wantSamples := offsets[:tt.wantSamples]
				wantReads := wantSamples
				if tt.wantProof || tt.alterGrant != nil {
					wantReads = append(slices.Clone(wantReads), tt.wantElapsed)
				}
				if !slices.Equal(samples, wantSamples) || !slices.Equal(reads, wantReads) {
					t.Fatalf("Confirm read at %v and sampled at %v, want reads at %v and samples at %v", reads, samples, wantReads, wantSamples)
				}
				if ok && (reply.Approval != a.approval() || reply.ServingAddress == nil || *reply.ServingAddress != packet.Primary.ServerAddress ||
					!reply.Flush.proves(a.approval(), parseLSN(packet.InsertLSN)) ||
					reply.ObservedAt != started.Add(tt.wantElapsed).UTC().Format(time.RFC3339Nano)) {
					t.Fatalf("Confirm did not return fresh evidence for the admitted stream and original boundary: %+v", reply)
				}
			})
		})
	}
}
