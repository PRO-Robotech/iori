// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc"

	"github.com/PRO-Robotech/iori/internal/apierror"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type quotaTargetRPC struct {
	ioriv1.InternalControllerServiceClient
	read func(string) error
}

func (c *quotaTargetRPC) GetTarget(_ context.Context, r *ioriv1.GetTargetRequest, _ ...grpc.CallOption) (*ioriv1.ControllerTarget, error) {
	if err := c.read(r.EnvironmentId); err != nil {
		return nil, err
	}
	return &ioriv1.ControllerTarget{Target: &ioriv1.ControllerTargetSummary{
		Address: &ioriv1.EnvironmentAddress{EnvironmentId: r.EnvironmentId},
	}}, nil
}

func TestManagedHTTPSSpacesOnlyTheCurrentProvisioningReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const id, other = "ien-0123456789abcdefg", "ien-0123456789abcdefh"
		start := time.Now()
		count := 0
		peer := &quotaTargetRPC{read: func(environment string) error {
			if environment == id {
				count++
				if count == 1 {
					return apierror.RateLimited(50 * time.Millisecond)
				}
			}
			return nil
		}}
		owner := &Client{targets: peer, timeout: 3 * time.Second}
		coordinator := &CoordinatorClient{&Client{targets: peer, timeout: 3 * time.Second}}
		parent, stop := context.WithTimeout(t.Context(), 2*time.Second)
		defer stop()
		ctx := WithManagedHTTPSProvisioning(parent, id)
		if _, err := coordinator.GetTarget(ctx, id); err != nil || time.Since(start) != managedReadSpacing || count != 2 {
			t.Fatalf("retry raced the next slot or counted the delay twice: %v, %v", err, time.Since(start))
		}
		if _, err := owner.GetTarget(ctx, other); err != nil || time.Since(start) != managedReadSpacing {
			t.Fatal("unrelated target shared the pacing clock")
		}
		separate := WithManagedHTTPSProvisioning(parent, id)
		if _, err := owner.GetTarget(separate, id); err != nil || time.Since(start) != managedReadSpacing {
			t.Fatal("unrelated operation shared the pacing clock")
		}
		short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
		defer cancel()
		if _, err := owner.GetTarget(short, id); !errors.Is(err, context.DeadlineExceeded) || count != 3 {
			t.Fatal("expired check dispatched an RPC")
		}
		if _, err := owner.GetTarget(ctx, id); err != nil || time.Since(start) != 2*managedReadSpacing || count != 4 {
			t.Fatal("embedded owner did not share the original clock or cancellation consumed a slot")
		}
		time.Sleep(2 * managedReadSpacing)
		if _, err := coordinator.GetTarget(ctx, id); err != nil || time.Since(start) != 4*managedReadSpacing {
			t.Fatal("already elapsed time was not credited")
		}
	})
}

func TestManagedHTTPSConcurrentReadersShareOneClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		var pacer managedReadPacer
		var wg sync.WaitGroup
		start := time.Now()
		for range 5 {
			wg.Go(func() {
				if err := pacer.wait(ctx); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if elapsed := time.Since(start); elapsed != 4*managedReadSpacing {
			t.Fatalf("five shared dispatches took %v", elapsed)
		}
	})
}

func TestControllerReadQuotaRejectionBoundaries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		throttle := apierror.RateLimited(time.Millisecond)
		for _, tc := range []struct {
			name  string
			reply *int
			err   error
		}{
			{"partial response", new(int), throttle},
			{"wrapped", nil, fmt.Errorf("ambiguous failure: %w", throttle)},
			{"mixed", nil, errors.Join(throttle, apierror.Dependency())},
			{"outside deadline", nil, apierror.RateLimited(time.Second)},
		} {
			calls := 0
			_, err := readWithQuotaRetry(ctx, true, func() (*int, error) {
				calls++
				return tc.reply, tc.err
			})
			if calls != 1 || err != tc.err || time.Since(start) != 0 {
				t.Fatalf("%s: ambiguous or expired request was retried", tc.name)
			}
		}
		calls := 0
		time.AfterFunc(10*time.Millisecond, cancel)
		_, err := readWithQuotaRetry(ctx, true, func() (*int, error) {
			calls++
			return nil, apierror.RateLimited(500 * time.Millisecond)
		})
		if !errors.Is(err, context.Canceled) || calls != 1 || time.Since(start) != 10*time.Millisecond {
			t.Fatal("cancellation did not stop a waiting discovery read")
		}
	})
}

// Model the installed 180/minute, burst-30 Project quota with no network
// latency to absorb dispatches. The discovery listing, admission webhook
// and startup validation all debit the same server budget.
func TestManagedHTTPSLeavesBudgetForProjectDiscovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const id = "ien-0123456789abcdefg"
		start := time.Now()
		anchor := start
		const capacity = 30 * time.Second
		credit := capacity
		var reads int
		charge := func() {
			now := time.Now()
			credit = min(capacity, credit+3*now.Sub(anchor))
			anchor = now
			if credit < time.Second {
				t.Fatalf("quota depleted after %d calls at %v", reads, now.Sub(start))
			}
			credit -= time.Second
			reads++
		}
		peer := &quotaTargetRPC{read: func(string) error { charge(); return nil }}
		controller := &CoordinatorClient{&Client{targets: peer, timeout: 3 * time.Second}}
		owner := &Client{targets: peer, timeout: 3 * time.Second}
		parent, cancel := context.WithTimeout(t.Context(), 120*time.Second)
		defer cancel()
		operation := WithManagedHTTPSProvisioning(parent, id)
		nextList, nextValidation := start, start
		// The two reads inside each of six route admissions are independent
		// of the 148 provisioning reads in a first successful pass.
		for i := 0; i < 148; i++ {
			if !time.Now().Before(nextList) {
				charge()
				nextList = nextList.Add(5 * time.Second)
			}
			if !time.Now().Before(nextValidation) {
				for range 7 {
					charge()
				}
				nextValidation = nextValidation.Add(45 * time.Second)
			}
			if i >= 90 && (i-90)%10 == 0 {
				charge()
				charge()
			}
			read := controller.GetTarget
			if i%4 == 1 || i%4 == 2 {
				read = owner.GetTarget
			}
			if _, err := read(operation, id); err != nil {
				t.Fatal(err)
			}
		}
		if reads != 186 || time.Since(start) != 147*managedReadSpacing {
			t.Fatalf("unexpected call count or dispatch span: %d in %v", reads, time.Since(start))
		}
	})
}
