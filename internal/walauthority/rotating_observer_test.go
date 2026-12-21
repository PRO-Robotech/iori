// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRotatingKindObserverReusesTLSAndPreservesObservationModes(t *testing.T) {
	var opens, fingerprints, closes int
	admission := kindAddressRefreshTestAdmission()
	const published = "10.1.2.4"
	client := rotatingObserverTestClient{
		streamObserverFunc: func(_ context.Context, got Admission) ([]StreamObservation, error) {
			if got != admission {
				t.Fatalf("unexpected live admission: %+v", got)
			}
			return []StreamObservation{{Generation: 1}}, nil
		},
		observeAddress: func(_ context.Context, got Admission, previous string) ([]StreamObservation, error) {
			if got != admission || previous != published {
				t.Fatalf("unexpected address proof inputs: %+v %q", got, previous)
			}
			return []StreamObservation{{Generation: 2}}, nil
		},
		observeReadiness: func(_ context.Context, got Admission) ([]StreamObservation, error) {
			if got != admission {
				t.Fatalf("unexpected readiness admission: %+v", got)
			}
			return []StreamObservation{{Generation: 3, Grants: DatabaseGrants{{Contract: "cli-login", DatabaseOID: 16390, LoginOID: 16502}}}}, nil
		},
	}
	observer, release := mustMakeRotatingObserver(t, func() ([32]byte, error) {
		fingerprints++
		return [32]byte{1}, nil
	}, func(context.Context) (StreamObserver, func(), error) {
		opens++
		return client, func() { closes++ }, nil
	})
	if opens != 0 {
		t.Fatal("constructor opened a TLS session before observation")
	}
	ctx := t.Context()
	for _, operation := range []struct {
		want StreamObservation
		call func() ([]StreamObservation, error)
	}{
		{StreamObservation{Generation: 1}, func() ([]StreamObservation, error) { return observer.ObserveStreams(ctx, admission) }},
		{StreamObservation{Generation: 2}, func() ([]StreamObservation, error) {
			return observer.(kindAddressObserver).observeKindAddress(ctx, admission, published)
		}},
		{StreamObservation{Generation: 3, Grants: DatabaseGrants{{Contract: "cli-login", DatabaseOID: 16390, LoginOID: 16502}}}, func() ([]StreamObservation, error) {
			return observer.(readinessStreamObserver).observeReadinessStreams(ctx, admission)
		}},
	} {
		result, err := operation.call()
		if err != nil || len(result) != 1 || result[0] != operation.want {
			t.Fatalf("observation mode %d returned %+v, %v", operation.want.Generation, result, err)
		}
	}
	release()
	release()
	if opens != 1 || closes != 1 || fingerprints != 7 {
		t.Fatalf("stable observer opened %d times, closed %d times, read %d fingerprints", opens, closes, fingerprints)
	}
	assertRotatingObserverDenied(t, observer, ctx)
}

func TestRotatingKindObserverRejectsProjectionAndOpenFailures(t *testing.T) {
	var fingerprint byte = 1
	var projectionErr, openErr error
	var opened, sampled int
	var closed atomic.Int32
	observer, release := mustMakeRotatingObserver(t, func() ([32]byte, error) {
		return [32]byte{fingerprint}, projectionErr
	}, func(context.Context) (StreamObserver, func(), error) {
		opened++
		generation := fingerprint
		client := streamObserverFunc(func(context.Context, Admission) ([]StreamObservation, error) {
			sampled++
			return []StreamObservation{{Generation: uint64(generation)}}, nil
		})
		return client, func() { closed.Add(1) }, openErr
	})
	observe := func(want uint64) {
		t.Helper()
		result, err := observer.ObserveStreams(t.Context(), testAdmission())
		if err != nil || len(result) != 1 || result[0].Generation != want {
			t.Fatalf("generation %d returned %+v, %v", want, result, err)
		}
	}
	observe(1)
	projectionErr = errors.New("projection read failed")
	assertRotatingObserverDenied(t, observer, t.Context())
	projectionErr = nil
	if opened != 1 || sampled != 1 {
		t.Fatalf("projection failure opened %d and sampled %d times", opened, sampled)
	}
	awaitRotatingObserverSlots(t, observer, 0)
	observe(1)
	fingerprint = 2
	openErr = errors.New("rotated TLS material invalid")
	assertRotatingObserverDenied(t, observer, t.Context())
	openErr = nil
	if opened != 3 || sampled != 2 {
		t.Fatalf("opening failure reused an old SQL client: %d opens, %d samples", opened, sampled)
	}
	awaitRotatingObserverSlots(t, observer, 0)
	observe(2)
	release()
	if closed.Load() != 4 {
		t.Fatalf("observer released %d of four created clients", closed.Load())
	}
}

func TestRotatingKindObserverSharesOpeningAndBoundsDrainingClients(t *testing.T) {
	var fingerprint atomic.Uint32
	fingerprint.Store(1)
	var opened, fingerprintReads atomic.Int32
	checked := make(chan struct{}, 2)
	started := make(chan uint32, 3)
	closing := make(chan uint32, 3)
	opening := make(chan struct{})
	first, second := make(chan struct{}), make(chan struct{})
	finishFirst := sync.OnceFunc(func() { close(first) })
	finishSecond := sync.OnceFunc(func() { close(second) })
	finishOpening := sync.OnceFunc(func() { close(opening) })
	observer, release := mustMakeRotatingObserver(t, func() ([32]byte, error) {
		if fingerprintReads.Add(1) <= 2 {
			checked <- struct{}{}
		}
		return [32]byte{byte(fingerprint.Load())}, nil
	}, func(ctx context.Context) (StreamObserver, func(), error) {
		opened.Add(1)
		version := fingerprint.Load()
		if version == 1 {
			select {
			case <-opening:
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}
		client := streamObserverFunc(func(ctx context.Context, _ Admission) ([]StreamObservation, error) {
			if version > 2 {
				return []StreamObservation{{Generation: uint64(version)}}, nil
			}
			started <- version
			stop := first
			if version == 2 {
				stop = second
			}
			select {
			case <-stop:
				return []StreamObservation{{Generation: uint64(version)}}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
		return client, func() { closing <- version }, nil
	})
	t.Cleanup(func() { finishOpening(); finishFirst(); finishSecond() })
	call := func() <-chan error {
		done := make(chan error, 1)
		go func() {
			result, err := observer.ObserveStreams(t.Context(), testAdmission())
			if len(result) != 0 {
				done <- errors.New("returned stale SQL evidence")
				return
			}
			done <- err
		}()
		return done
	}
	a, b := call(), call()
	awaitRotatingObserver(t, checked)
	awaitRotatingObserver(t, checked)
	finishOpening()
	for range 2 {
		if got := awaitRotatingObserver(t, started); got != 1 {
			t.Fatalf("first generation SQL used %d", got)
		}
	}
	if opened.Load() != 1 {
		t.Fatalf("concurrent stable observers opened %d clients", opened.Load())
	}
	fingerprint.Store(2)
	c := call()
	if got := awaitRotatingObserver(t, started); got != 2 {
		t.Fatalf("rotated SQL used %d", got)
	}
	select {
	case got := <-closing:
		t.Fatalf("generation %d closed while SQL was active", got)
	default:
	}
	fingerprint.Store(3)
	assertRotatingObserverDenied(t, observer, t.Context())
	if opened.Load() != 2 {
		t.Fatalf("rotation opened %d concurrent clients", opened.Load())
	}
	finishFirst()
	for _, done := range []<-chan error{a, b} {
		if err := awaitRotatingObserver(t, done); !errors.Is(err, errPostgresUnproven) {
			t.Fatalf("earlier TLS generation leaked SQL evidence: %v", err)
		}
	}
	if got := awaitRotatingObserver(t, closing); got != 1 {
		t.Fatalf("closed generation %d before first completed", got)
	}
	finishSecond()
	if err := awaitRotatingObserver(t, c); !errors.Is(err, errPostgresUnproven) {
		t.Fatalf("second TLS generation leaked SQL evidence: %v", err)
	}
	release()
	if got := awaitRotatingObserver(t, closing); got != 2 {
		t.Fatalf("closed wrong generation: %d", got)
	}
}

func TestRotatingKindObserverRejectsChangedFingerprintAfterOpenOrSQL(t *testing.T) {
	for _, changeDuringOpen := range []bool{true, false} {
		name := "during SQL"
		if changeDuringOpen {
			name = "during open"
		}
		t.Run(name, func(t *testing.T) {
			var fingerprint atomic.Uint32
			var samples atomic.Int32
			fingerprint.Store(1)
			started, proceed := make(chan struct{}), make(chan struct{})
			finish := sync.OnceFunc(func() { close(proceed) })
			wait := func(ctx context.Context) {
				close(started)
				select {
				case <-proceed:
				case <-ctx.Done():
				}
			}
			observer, _ := mustMakeRotatingObserver(t, func() ([32]byte, error) {
				return [32]byte{byte(fingerprint.Load())}, nil
			}, func(ctx context.Context) (StreamObserver, func(), error) {
				if changeDuringOpen {
					wait(ctx)
				}
				client := streamObserverFunc(func(ctx context.Context, _ Admission) ([]StreamObservation, error) {
					samples.Add(1)
					if !changeDuringOpen {
						wait(ctx)
					}
					return []StreamObservation{{Generation: 1}}, nil
				})
				return client, func() {}, nil
			})
			t.Cleanup(finish)
			done := make(chan error, 1)
			go func() {
				result, err := observer.ObserveStreams(t.Context(), testAdmission())
				if len(result) != 0 {
					err = errors.New("returned stale SQL evidence")
				}
				done <- err
			}()
			awaitRotatingObserver(t, started)
			fingerprint.Store(2)
			finish()
			if err := awaitRotatingObserver(t, done); !errors.Is(err, errPostgresUnproven) {
				t.Fatalf("generation changed %s: %v", name, err)
			}
			if changeDuringOpen && samples.Load() != 0 {
				t.Fatal("SQL ran for an observer opened while the TLS generation changed")
			}
		})
	}
}

func TestRotatingKindObserverReleaseCancelsAndJoinsSQL(t *testing.T) {
	started, canceled, finishSQL := make(chan struct{}), make(chan struct{}), make(chan struct{})
	closed, released := make(chan struct{}), make(chan struct{})
	finish := sync.OnceFunc(func() { close(finishSQL) })
	observer, release := mustMakeRotatingObserver(t, func() ([32]byte, error) { return [32]byte{1}, nil },
		func(context.Context) (StreamObserver, func(), error) {
			client := streamObserverFunc(func(ctx context.Context, _ Admission) ([]StreamObservation, error) {
				close(started)
				<-ctx.Done()
				close(canceled)
				<-finishSQL
				return []StreamObservation{{Generation: 1}}, nil
			})
			return client, func() { close(closed) }, nil
		})
	t.Cleanup(finish)
	done := make(chan error, 1)
	go func() {
		_, err := observer.ObserveStreams(t.Context(), testAdmission())
		done <- err
	}()
	awaitRotatingObserver(t, started)
	go func() { release(); close(released) }()
	awaitRotatingObserver(t, canceled)
	select {
	case <-closed:
		t.Fatal("release closed a SQL observer before its active operation returned")
	case <-released:
		t.Fatal("release returned before its active operation returned")
	default:
	}
	finish()
	if err := awaitRotatingObserver(t, done); !errors.Is(err, errPostgresUnproven) {
		t.Fatalf("release published a canceled observation: %v", err)
	}
	awaitRotatingObserver(t, released)
	awaitRotatingObserver(t, closed)
	assertRotatingObserverDenied(t, observer, t.Context())
}

type rotatingObserverTestClient struct {
	streamObserverFunc
	observeAddress   func(context.Context, Admission, string) ([]StreamObservation, error)
	observeReadiness func(context.Context, Admission) ([]StreamObservation, error)
}

func (o rotatingObserverTestClient) observeKindAddress(ctx context.Context, a Admission, published string) ([]StreamObservation, error) {
	return o.observeAddress(ctx, a, published)
}

func (o rotatingObserverTestClient) observeReadinessStreams(ctx context.Context, a Admission) ([]StreamObservation, error) {
	return o.observeReadiness(ctx, a)
}

func mustMakeRotatingObserver(t *testing.T, generation func() ([32]byte, error),
	open func(context.Context) (StreamObserver, func(), error),
) (StreamObserver, func()) {
	t.Helper()
	observer, release, err := NewRotatingKindObserver(t.Context(), generation, open)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	return observer, release
}

func assertRotatingObserverDenied(t *testing.T, observer StreamObserver, ctx context.Context) {
	t.Helper()
	if result, err := observer.ObserveStreams(ctx, testAdmission()); len(result) != 0 || !errors.Is(err, errPostgresUnproven) {
		t.Fatalf("unexpected evidence: %+v, %v", result, err)
	}
}

func awaitRotatingObserver[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case result := <-ch:
		return result
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the observer")
		var zero T
		return zero
	}
}

func awaitRotatingObserverSlots(t *testing.T, observer StreamObserver, want int) {
	t.Helper()
	rotating := observer.(*rotatingKindObserver)
	until := time.Now().Add(2 * time.Second)
	for {
		rotating.mu.Lock()
		got := rotating.allocated
		rotating.mu.Unlock()
		if got == want {
			return
		}
		if !time.Now().Before(until) {
			t.Fatalf("observer has %d allocated clients, want %d", got, want)
		}
		time.Sleep(time.Millisecond)
	}
}
