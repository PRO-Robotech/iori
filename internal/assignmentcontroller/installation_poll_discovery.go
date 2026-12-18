// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"sync"
	"time"
)

// Leave time for a full discovery walk and retries within the installed
// readiness marker's two-minute lifetime, including during a long batch.
const installationDiscoveryRefresh = 45 * time.Second

type installationDiscoveryCallbacks struct {
	ctx     context.Context
	account *accountDiscovery
	emit    func(Event)
	observe func(error)

	mu       sync.Mutex
	failures uint64
}

func (c *installationDiscoveryCallbacks) event(event Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.emit(event)
}

func (c *installationDiscoveryCallbacks) failure(event Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ctx.Err() == nil {
		c.failures++
		c.observeDiscovery(event.Err)
		c.emit(event)
	}
}

func (c *installationDiscoveryCallbacks) failureCount() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.failures
}

func (c *installationDiscoveryCallbacks) complete(ctx context.Context, failuresAtStart uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ctx.Err() != nil || failuresAtStart != c.failures {
		return false
	}
	c.observeDiscovery(nil)
	return true
}

func (c *installationDiscoveryCallbacks) observeDiscovery(err error) {
	c.account.mu.Lock()
	c.account.ready = err == nil
	c.account.mu.Unlock()
	c.observe(err)
}

func (c *Controller) scanInstallationUpdates(ctx context.Context, interval time.Duration, updates chan<- []targetCandidate,
	preparations chan<- func(), callbacks *installationDiscoveryCallbacks,
) {
	// A cheap listing and a validated walk each have their own cursor. The
	// normal pass keeps its cursor so ordinary reconciliation covers all pages.
	listing := &accountDiscovery{reader: c.account.reader, template: c.account.template}
	validation := &accountDiscovery{reader: c.account.reader, template: c.account.template}
	refreshAt := time.Now().Add(installationDiscoveryRefresh)
	var failuresAtStart uint64
	delay := interval
	if updates == nil {
		delay = max(interval, time.Until(refreshAt))
	}
	for waitForPoll(ctx, delay) {
		var hints []targetCandidate
		account := listing
		refresh := !time.Now().Before(refreshAt)
		if refresh {
			account = validation
			if validation.atStart() {
				failuresAtStart = callbacks.failureCount()
			}
		}
		failed := false
		err := c.walkTargets(ctx, account, func(candidate targetCandidate) error {
			if refresh {
				if err := c.validateInstallationCandidate(ctx, candidate, preparations); err != nil {
					return err
				}
			}
			if updates != nil {
				hints = append(hints, candidate)
			}
			return nil
		}, func(event Event) {
			if ctx.Err() != nil {
				return
			}
			if !failed {
				failed = true
				callbacks.failure(event)
			} else {
				callbacks.event(event)
			}
		})
		if refresh && validation.atStart() && err == nil && callbacks.complete(ctx, failuresAtStart) {
			refreshAt = time.Now().Add(installationDiscoveryRefresh)
		}

		delay = interval
		untilRefresh := max(interval, time.Until(refreshAt))
		if updates == nil {
			delay = untilRefresh
			continue
		}
		// Keep one outstanding result. A verified discovery pass can replace
		// it when the effects worker has been busy until the refresh is due.
		timer := time.NewTimer(untilRefresh)
		select {
		case updates <- hints:
		case <-timer.C:
			delay = 0
		case <-ctx.Done():
		}
		timer.Stop()
	}
}

func (c *Controller) validateInstallationCandidate(ctx context.Context, candidate targetCandidate, preparations chan<- func()) error {
	validate := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		enrollment, _, err := c.enrollCandidate(ctx, candidate)
		if release := enrollment.releaseInstallationOwner; release != nil {
			release()
		}
		return err
	}
	// Foreign enrollment first checks that the fresh target exactly matches
	// the summary. Active factory enrollments only read the durable slot
	// receipt and construct a lazy owner. Pending identity provisioning can
	// write shared Namespace and ServiceAccount resources.
	if !candidate.foreign || (c.account.workloadFactory != nil && candidate.summary.GetMode() == activeMode) {
		return validate()
	}
	result := make(chan error, 1)
	select {
	case preparations <- func() { result <- validate() }:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
