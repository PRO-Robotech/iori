// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestDatabaseOrderPollDropsPriorDiscoveryOnWithdrawal(t *testing.T) {
	coordinator := &orderPollingFixture{
		orders: []dborderbridge.SourceOrder{{Key: dborderowner.Key{RequestID: "notes"}}},
	}
	config := NativeDatabaseOrderRuntime{DiscoveryTimeout: time.Second, ReconcileTimeout: time.Second}
	pollDatabaseOrders(t.Context(), coordinator, config)
	coordinator.discoveryError = dborderowner.ErrDenied
	pollDatabaseOrders(t.Context(), coordinator, config)
	if !slices.Equal(coordinator.attempts, []string{"notes"}) {
		t.Fatalf("poll reused an order after discovery was denied: %v", coordinator.attempts)
	}
}

func TestDatabaseOrderPollStopsBetweenAttempts(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	coordinator := &orderPollingFixture{
		orders: []dborderbridge.SourceOrder{
			{Key: dborderowner.Key{RequestID: "notes"}},
			{Key: dborderowner.Key{RequestID: "analytics"}},
		},
		cancel: cancel,
	}
	pollDatabaseOrders(ctx, coordinator, NativeDatabaseOrderRuntime{DiscoveryTimeout: time.Second, ReconcileTimeout: time.Second})
	if !slices.Equal(coordinator.attempts, []string{"notes"}) {
		t.Fatalf("poll advanced another order after cancellation: %v", coordinator.attempts)
	}
}

type orderPollingFixture struct {
	orders         []dborderbridge.SourceOrder
	discoveryError error
	attempts       []string
	cancel         context.CancelFunc
}

func (f *orderPollingFixture) Discover(context.Context) ([]dborderbridge.SourceOrder, error) {
	return f.orders, f.discoveryError
}

func (f *orderPollingFixture) Reconcile(ctx context.Context, requestID string) (dborderbridge.Result, error) {
	if _, bounded := ctx.Deadline(); !bounded {
		return dborderbridge.Result{}, dborderowner.ErrUnavailable
	}
	f.attempts = append(f.attempts, requestID)
	if f.cancel != nil {
		f.cancel()
	}
	return dborderbridge.Result{Stage: dborderbridge.AcceptedStage}, nil
}
