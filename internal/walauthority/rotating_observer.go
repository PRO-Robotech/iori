// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"sync"
)

// Bound the number of observers even if a rotation coincides with slow SQL
// or pool cleanup. Allow one old observer to drain while its replacement runs.
const maxRotatingKindObservers = 2

type rotatingKindObserver struct {
	ctx        context.Context
	generation func() ([32]byte, error)
	open       func(context.Context) (StreamObserver, func(), error)

	mu        sync.Mutex
	current   *kindObserverGeneration
	opening   *kindObserverOpening
	allocated int
	clients   sync.WaitGroup
}

type kindObserverGeneration struct {
	fingerprint [32]byte
	observer    StreamObserver
	close       func()
	users       int
}

type kindObserverOpening struct {
	fingerprint [32]byte
	done        chan struct{}
	invalidated bool
	result      *kindObserverGeneration
}

var (
	_ StreamObserver          = (*rotatingKindObserver)(nil)
	_ kindAddressObserver     = (*rotatingKindObserver)(nil)
	_ readinessStreamObserver = (*rotatingKindObserver)(nil)
)

// NewRotatingKindObserver opens SQL observers on demand for the current
// TLS fingerprint. The supplied context belongs to the controller lifetime.
// Closing cancels observations and joins current and retired clients.
func NewRotatingKindObserver(ctx context.Context, generation func() ([32]byte, error),
	open func(context.Context) (StreamObserver, func(), error),
) (StreamObserver, func(), error) {
	if ctx == nil || generation == nil || open == nil {
		return nil, nil, errInvalidConfig
	}
	if verificationExpired(ctx) {
		return nil, nil, errPostgresUnproven
	}
	live, cancel := context.WithCancel(ctx)
	observer := &rotatingKindObserver{ctx: live, generation: generation, open: open}
	closeObserver := sync.OnceFunc(func() {
		cancel()
		observer.mu.Lock()
		observer.retireLocked()
		observer.mu.Unlock()
		// Cancellation and the mutex barrier prevent further reservations.
		observer.clients.Wait()
	})
	return observer, closeObserver, nil
}

func (o *rotatingKindObserver) ObserveStreams(ctx context.Context, admission Admission) ([]StreamObservation, error) {
	return o.observe(ctx, func(ctx context.Context, observer StreamObserver) ([]StreamObservation, error) {
		return observer.ObserveStreams(ctx, admission)
	})
}

func (o *rotatingKindObserver) observeKindAddress(ctx context.Context, admission Admission, published string) ([]StreamObservation, error) {
	return o.observe(ctx, func(ctx context.Context, observer StreamObserver) ([]StreamObservation, error) {
		if address, ok := observer.(kindAddressObserver); ok {
			return address.observeKindAddress(ctx, admission, published)
		}
		return nil, errPostgresUnproven
	})
}

func (o *rotatingKindObserver) observeReadinessStreams(ctx context.Context, admission Admission) ([]StreamObservation, error) {
	return o.observe(ctx, func(ctx context.Context, observer StreamObserver) ([]StreamObservation, error) {
		if readiness, ok := observer.(readinessStreamObserver); ok {
			return readiness.observeReadinessStreams(ctx, admission)
		}
		return nil, errPostgresUnproven
	})
}

func (o *rotatingKindObserver) observe(ctx context.Context,
	read func(context.Context, StreamObserver) ([]StreamObservation, error),
) ([]StreamObservation, error) {
	if ctx == nil || verificationExpired(ctx) || verificationExpired(o.ctx) {
		return nil, errPostgresUnproven
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(o.ctx, cancel)
	defer stop()

	client, err := o.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer o.release(client)
	if verificationExpired(ctx) || verificationExpired(o.ctx) {
		return nil, errPostgresUnproven
	}
	observed, readErr := read(ctx, client.observer)
	o.mu.Lock()
	_, generationErr := o.readGenerationLocked(ctx)
	current := client == o.current
	o.mu.Unlock()
	if generationErr != nil || !current || verificationExpired(ctx) || verificationExpired(o.ctx) {
		return nil, errPostgresUnproven
	}
	if readErr != nil {
		return nil, readErr
	}
	return observed, nil
}

func (o *rotatingKindObserver) acquire(ctx context.Context) (*kindObserverGeneration, error) {
	o.mu.Lock()
	fingerprint, err := o.readGenerationLocked(ctx)
	if err != nil {
		o.mu.Unlock()
		return nil, err
	}
	if client := o.current; client != nil {
		client.users++
		o.mu.Unlock()
		return client, nil
	}
	if opening := o.opening; opening != nil {
		invalidated := opening.invalidated
		o.mu.Unlock()
		if invalidated {
			return nil, errPostgresUnproven
		}
		return o.waitForOpening(ctx, opening)
	}
	if o.allocated >= maxRotatingKindObservers {
		o.mu.Unlock()
		return nil, errPostgresUnproven
	}
	opening := &kindObserverOpening{fingerprint: fingerprint, done: make(chan struct{})}
	o.opening = opening
	o.allocated++
	o.clients.Add(1)
	o.mu.Unlock()
	return o.finishOpening(ctx, opening)
}

func (o *rotatingKindObserver) waitForOpening(ctx context.Context, opening *kindObserverOpening) (*kindObserverGeneration, error) {
	select {
	case <-ctx.Done():
		return nil, errPostgresUnproven
	case <-opening.done:
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	_, err := o.readGenerationLocked(ctx)
	if err != nil || o.current == nil || o.current != opening.result {
		return nil, errPostgresUnproven
	}
	o.current.users++
	return o.current, nil
}

func (o *rotatingKindObserver) finishOpening(ctx context.Context, opening *kindObserverOpening) (*kindObserverGeneration, error) {
	observer, closeObserver, openErr := o.open(ctx)
	o.mu.Lock()
	defer o.mu.Unlock()
	defer func() {
		o.opening = nil
		close(opening.done)
	}()
	_, err := o.readGenerationLocked(ctx)
	if openErr != nil || err != nil || opening.invalidated || observer == nil || closeObserver == nil {
		go o.dispose(closeObserver)
		return nil, errPostgresUnproven
	}
	client := &kindObserverGeneration{fingerprint: opening.fingerprint, observer: observer, close: closeObserver, users: 1}
	opening.result, o.current = client, client
	return client, nil
}

// Caller holds mu. Read fingerprints in order, while opening pools and
// querying SQL outside the lock. A generation that has been superseded
// cannot become current again merely because the files changed back.
func (o *rotatingKindObserver) readGenerationLocked(ctx context.Context) ([32]byte, error) {
	if verificationExpired(ctx) || verificationExpired(o.ctx) {
		return [32]byte{}, errPostgresUnproven
	}
	fingerprint, err := o.generation()
	if verificationExpired(ctx) || verificationExpired(o.ctx) {
		return [32]byte{}, errPostgresUnproven
	}
	if o.current != nil && (err != nil || o.current.fingerprint != fingerprint) {
		o.retireLocked()
	}
	if o.opening != nil && (err != nil || o.opening.fingerprint != fingerprint) {
		o.opening.invalidated = true
	}
	if err != nil {
		return [32]byte{}, errPostgresUnproven
	}
	return fingerprint, nil
}

// Caller holds mu.
func (o *rotatingKindObserver) retireLocked() {
	client := o.current
	o.current = nil
	if client != nil && client.users == 0 {
		go o.dispose(client.close)
	}
}

func (o *rotatingKindObserver) release(client *kindObserverGeneration) {
	o.mu.Lock()
	defer o.mu.Unlock()
	client.users--
	if client != o.current && client.users == 0 {
		go o.dispose(client.close)
	}
}

func (o *rotatingKindObserver) dispose(closeObserver func()) {
	defer o.clients.Done()
	if closeObserver != nil {
		closeObserver()
	}
	o.mu.Lock()
	o.allocated--
	o.mu.Unlock()
}
