// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"net/http"
	"sync"
	"time"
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
	if config.Profile != ProfileKindSingleNode {
		return nil, nil, errInvalidConfig
	}
	api, err := newWALPublication(config)
	if err != nil {
		return nil, nil, err
	}
	verifier, release, err := newKindVerificationEngine(ctx, config.InstallationID, api.config.Timeout, open)
	if err != nil {
		return nil, nil, err
	}
	api.lifetime, api.respond = verifier.kindBackend.ctx, verifier.respondLocal
	return &walOwner{walPublication: api, walVerification: verifier}, release, nil
}

func newKindVerificationEngine(ctx context.Context, installationID string, timeout time.Duration,
	open func(context.Context) (AdmissionReader, StreamObserver, func() error, error),
) (*walVerification, func() error, error) {
	if timeout == 0 {
		timeout = defaultTimeout
	}
	if ctx == nil || !wireID.MatchString(installationID) || timeout < 0 || timeout > maxTimeout || open == nil {
		return nil, nil, errInvalidConfig
	}
	ctx, cancel := context.WithCancel(ctx)
	backend := &kindOwnerBackend{ctx: ctx, open: open}
	verifier := &walVerification{installationID: installationID, profile: ProfileKindSingleNode, timeout: timeout, kindBackend: backend}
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
	return verifier, release, nil
}

type kindOwnerBackend struct {
	ctx  context.Context
	open func(context.Context) (AdmissionReader, StreamObserver, func() error, error)

	mu      sync.Mutex
	opening chan struct{}
	release func() error
}

func (b *kindOwnerBackend) prepare(ctx context.Context, owner *walVerification) bool {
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
