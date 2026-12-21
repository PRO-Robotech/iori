// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"net/http"
	"sync"
)

// NewLazyKindOwner serves before enrollment is available. Its readiness
// controller opens the enrolled backend independently of incoming requests.
func NewLazyKindOwner(ctx context.Context, config OwnerConfig,
	open func(context.Context) (AdmissionReader, StreamObserver, func() error, error),
) (http.Handler, func() error, error) {
	owner, release, err := newLazyKindOwner(ctx, config, open)
	if err != nil {
		return nil, nil, err
	}
	return owner, owner.startReadiness(ctx, release), nil
}

func newLazyKindOwner(ctx context.Context, config OwnerConfig,
	open func(context.Context) (AdmissionReader, StreamObserver, func() error, error),
) (*walOwner, func() error, error) {
	if ctx == nil || config.Profile != ProfileKindSingleNode || open == nil {
		return nil, nil, errInvalidConfig
	}
	owner, err := newOwner(config)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	backend := &kindOwnerBackend{ctx: ctx, open: open}
	owner.kindBackend = backend
	release := sync.OnceValue(func() error {
		cancel()
		backend.mu.Lock()
		opening, closeBackend := backend.opening, backend.release
		backend.mu.Unlock()
		if opening != nil {
			<-opening
		}
		if closeBackend != nil {
			return closeBackend()
		}
		return nil
	})
	return owner, release, nil
}

type kindOwnerBackend struct {
	ctx  context.Context
	open func(context.Context) (AdmissionReader, StreamObserver, func() error, error)

	mu      sync.Mutex
	opening chan struct{}
	release func() error
}

func (b *kindOwnerBackend) prepare(ctx context.Context, owner *walOwner) bool {
	b.mu.Lock()
	if b.ctx.Err() != nil || verificationExpired(ctx) || b.release != nil {
		ready := b.release != nil && b.ctx.Err() == nil && !verificationExpired(ctx)
		b.mu.Unlock()
		return ready
	}
	if opening := b.opening; opening != nil {
		b.mu.Unlock()
		select {
		case <-ctx.Done():
			return false
		case <-b.ctx.Done():
			return false
		case <-opening:
			b.mu.Lock()
			defer b.mu.Unlock()
			return b.release != nil && b.ctx.Err() == nil && !verificationExpired(ctx)
		}
	}
	b.opening = make(chan struct{})
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		close(b.opening)
		b.opening = nil
		b.mu.Unlock()
	}()

	reader, observer, release, err := b.open(ctx)
	b.mu.Lock()
	if err == nil && reader != nil && observer != nil && release != nil && b.ctx.Err() == nil && !verificationExpired(ctx) {
		// Only the first successful open publishes the original enrollment.
		// Subsequent requests reuse connections and independently verify the live evidence.
		owner.reader, owner.observer, b.release = reader, observer, release
		b.mu.Unlock()
		return true
	}
	b.mu.Unlock()
	if release != nil {
		_ = release()
	}
	return false
}
