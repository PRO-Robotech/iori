// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"sync"
	"time"

	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/apierror"
)

type discoveryReadKey struct{}
type managedHTTPSReadKey struct{}

const (
	readQuotaRetries = 2
	// A single HTTPS operation can run several dozen consecutive checks.
	// Leave room in the 180 reads/minute Project budget for polling and
	// validation. The server still authorizes and charges every RPC.
	managedReadSpacing = time.Minute / 150
)

// WithInstallationDiscoveryReadRetries applies only to the native installation
// listing and its read-only validation, including the embedded slot owner.
// ListAssignedProjects has its own Account quota and is outside this scope.
func WithInstallationDiscoveryReadRetries(ctx context.Context) context.Context {
	return context.WithValue(ctx, discoveryReadKey{}, true)
}

func discoveryRead(ctx context.Context) bool {
	ok, _ := ctx.Value(discoveryReadKey{}).(bool)
	return ok
}

type managedHTTPSReads struct {
	environment string
	pacer       *managedReadPacer
}

// WithManagedHTTPSReadRetries permits a bounded admission retry for one
// Environment. Its caller must supply a deadline.
func WithManagedHTTPSReadRetries(ctx context.Context, environmentID string) context.Context {
	return context.WithValue(ctx, managedHTTPSReadKey{}, managedHTTPSReads{environment: environmentID})
}

// WithManagedHTTPSProvisioning shares the dispatch clock across the controller
// and embedded owner for this operation only. Admission has its own deadline.
func WithManagedHTTPSProvisioning(ctx context.Context, environmentID string) context.Context {
	return context.WithValue(ctx, managedHTTPSReadKey{}, managedHTTPSReads{
		environment: environmentID, pacer: &managedReadPacer{},
	})
}

type managedReadPacer struct {
	mu   sync.Mutex
	next time.Time
}

// Space starts, accounting for the time already spent in RPCs and other work.
// Recheck the clock under the lock after every wakeup, even for concurrent
// readers. Cancellation during a wait never reserves a later slot.
func (p *managedReadPacer) wait(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		p.mu.Lock()
		now := time.Now()
		delay := p.next.Sub(now)
		if delay <= 0 {
			p.next = now.Add(managedReadSpacing)
		}
		p.mu.Unlock()
		if delay <= 0 {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}

// Every retry invokes the authenticated RPC again under its original
// transport deadline. Never retry a partial reply or a wrapped failure.
func readWithQuotaRetry[T any](ctx context.Context, retry bool, read func() (*T, error)) (*T, error) {
	deadline, bounded := ctx.Deadline()
	for retries := 0; ; retries++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		reply, err := read()
		if !retry || !bounded || err == nil || reply != nil || retries >= readQuotaRetries {
			return reply, err
		}
		rpc, ok := err.(interface{ GRPCStatus() *status.Status })
		if !ok {
			return nil, err
		}
		delay := apierror.RateLimitDelay(rpc.GRPCStatus())
		if delay <= 0 || delay >= time.Until(deadline) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
	}
}
