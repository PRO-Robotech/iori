//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

func TestCNPGIngressWaitResultIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newCNPGIngressWaitQueue(t.Context())
		until := time.Now().Add(5 * time.Second)
		first := networkIntentFixture()
		second := networkIntentFixture()
		second.Scope.AccountID = "acc0123456789abcdefh"
		second.Scope.Revision = "5"
		a := startCNPGQueuedWorkloadWait(t.Context(), q, first, until)
		synctest.Wait()
		b := startCNPGQueuedWorkloadWait(t.Context(), q, second, until)
		synctest.Wait()

		if err := q.complete(cnpgIngressWaitResult{ID: uuid.NewString(), Code: cnpgIngressWaitOK, ValidUntil: &until}); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("unissued result: %v", err)
		}

		one, two := pullCNPGIngressTestTicket(t, q), pullCNPGIngressTestTicket(t, q)
		if one.ID == two.ID || !reflect.DeepEqual(one.Intent, &first) || !reflect.DeepEqual(two.Intent, &second) {
			t.Fatalf("distinct exact inputs were mixed: %#v %#v", one, two)
		}
		if err := q.complete(cnpgIngressWaitResult{ID: two.ID, Code: cnpgIngressWaitDenied}); err != nil {
			t.Fatal(err)
		}
		if err := <-b; !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("second request: %v", err)
		}
		select {
		case err := <-a:
			t.Fatalf("another account's result reached the first request: %v", err)
		default:
		}

		if err := q.complete(cnpgIngressWaitResult{ID: uuid.NewString(), Code: cnpgIngressWaitOK, ValidUntil: &until}); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("unknown ID: %v", err)
		}
		expired := time.Now()
		if err := q.complete(cnpgIngressWaitResult{ID: one.ID, Code: cnpgIngressWaitOK, ValidUntil: &expired}); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("outdated observation: %v", err)
		}
		beyond := one.Deadline.Add(time.Nanosecond)
		if err := q.complete(cnpgIngressWaitResult{ID: one.ID, Code: cnpgIngressWaitOK, ValidUntil: &beyond}); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("observation past ticket deadline: %v", err)
		}
		if err := q.complete(cnpgIngressWaitResult{ID: one.ID, Code: cnpgIngressWaitOK}); !errors.Is(err, dborderowner.ErrInvalid) {
			t.Fatalf("unconfirmed success: %v", err)
		}

		reply := cnpgIngressWaitResult{ID: one.ID, Code: cnpgIngressWaitOK, ValidUntil: &one.Deadline}
		finished := make(chan error, 2)
		go func() { finished <- q.complete(reply) }()
		go func() { finished <- q.complete(reply) }()
		err1, err2 := <-finished, <-finished
		if (err1 != nil && err2 != nil) || (err1 == nil && err2 == nil) ||
			(err1 != nil && !errors.Is(err1, dborderowner.ErrDenied)) || (err2 != nil && !errors.Is(err2, dborderowner.ErrDenied)) {
			t.Fatalf("completion must win once: %v, %v", err1, err2)
		}
		if err := <-a; err != nil {
			t.Fatalf("first exact request: %v", err)
		}
	})
}

func TestCNPGIngressWaitDeadlineCancellationAndCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		run, stop := context.WithCancel(t.Context())
		defer stop()
		q := newCNPGIngressWaitQueue(run)
		request, cancel := context.WithCancel(t.Context())
		defer cancel()
		until := time.Now().Add(2 * time.Second)
		intent := networkIntentFixture()

		work := startCNPGQueuedWorkloadWait(request, q, intent, until)
		claimed := pullCNPGIngressTestTicket(t, q)
		for i := 1; i < cnpgIngressWaitLimit; i++ {
			startCNPGQueuedWorkloadWait(request, q, intent, until)
		}
		synctest.Wait()
		if err := q.workload(t.Context(), intent, until); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("queue limit with both claimed and queued requests: %v", err)
		}
		time.Sleep(time.Until(claimed.Deadline))
		pullCNPGIngressTestTicket(t, q)
		if err := q.workload(t.Context(), intent, until); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("queue limit after an expired claim was requeued: %v", err)
		}
		cancel()
		if err := <-work; !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("cancel after claim: %v", err)
		}
		if err := q.complete(cnpgIngressWaitResult{ID: claimed.ID, Code: cnpgIngressWaitOK, ValidUntil: &until}); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("result after cancellation: %v", err)
		}
		synctest.Wait()
		assertCNPGIngressQueueEmpty(t, q)

		timed, cancelTimed := context.WithDeadline(t.Context(), time.Now().Add(time.Second))
		defer cancelTimed()
		withoutReply := startCNPGQueuedWorkloadWait(timed, q, intent, until)
		lost := pullCNPGIngressTestTicket(t, q)
		deadline, _ := timed.Deadline()
		if !lost.Deadline.Before(deadline) || !time.Now().Before(lost.Deadline) {
			t.Fatalf("ticket deadline = %s, caller deadline = %s", lost.Deadline, deadline)
		}
		if err := <-withoutReply; !errors.Is(err, dborderowner.ErrUnavailable) || !time.Now().Equal(deadline) {
			t.Fatalf("no controller response: %v at %s, deadline %s", err, time.Now(), deadline)
		}
		next := startCNPGQueuedWorkloadWait(t.Context(), q, intent, time.Now().Add(time.Second))
		current := pullCNPGIngressTestTicket(t, q)
		if current.ID == lost.ID {
			t.Fatal("retry reused ticket ID")
		}
		if err := q.complete(cnpgIngressWaitResult{ID: lost.ID, Code: cnpgIngressWaitOK, ValidUntil: &lost.Deadline}); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("old response against new request: %v", err)
		}
		synctest.Wait()
		select {
		case err := <-next:
			t.Fatalf("old response completed retry: %v", err)
		default:
		}

		stop()
		if err := <-next; !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("shutdown: %v", err)
		}
		if _, err := q.pull(t.Context()); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("pull after shutdown: %v", err)
		}
		assertCNPGIngressQueueEmpty(t, q)
	})
}

func TestCNPGIngressWaitLongPoll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newCNPGIngressWaitQueue(t.Context())
		begun := time.Now()
		ticket, err := q.pull(t.Context())
		if ticket != nil || err != nil || time.Since(begun) != cnpgIngressLongPoll {
			t.Fatalf("empty pull: %+v, %v after %s", ticket, err, time.Since(begun))
		}
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		begun = time.Now()
		ticket, err = q.pull(ctx)
		if ticket != nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(begun) != 100*time.Millisecond {
			t.Fatalf("cancelled empty pull: %+v, %v after %s", ticket, err, time.Since(begun))
		}
	})
}

func TestCNPGIngressWaitRecoversLostTicketAndResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newCNPGIngressWaitQueue(t.Context())
		until := time.Now().Add(workloaddelivery.MaxPrepareDuration)
		intent := networkIntentFixture()
		waiter := startCNPGQueuedWorkloadWait(t.Context(), q, intent, until)
		// The first pull response is lost, so nobody begins its observation.
		first := pullCNPGIngressTestTicket(t, q)
		time.Sleep(time.Until(first.Deadline) - 100*time.Millisecond)
		second := pullCNPGIngressTestTicket(t, q)
		if first.ID == second.ID || !reflect.DeepEqual(second.Intent, &intent) || !time.Now().Equal(first.Deadline) {
			t.Fatalf("long poll did not recover the exact lost ticket at expiry: %+v", second)
		}
		if err := q.complete(cnpgIngressWaitResult{ID: first.ID, Code: cnpgIngressWaitDenied}); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("outdated denial: %v", err)
		}

		// The second observation succeeds, but the completion request is lost.
		lost := cnpgIngressWaitResult{ID: second.ID, Code: cnpgIngressWaitOK, ValidUntil: &second.Deadline}
		other := intent
		other.Scope.Revision = "5"
		otherWaiter := startCNPGQueuedWorkloadWait(t.Context(), q, other, until)
		synctest.Wait()
		time.Sleep(time.Until(second.Deadline))
		if err := q.complete(lost); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("expired result before reclaim: %v", err)
		}
		unrelated := pullCNPGIngressTestTicket(t, q)
		if !reflect.DeepEqual(unrelated.Intent, &other) {
			t.Fatal("retry jumped ahead of queued work")
		}
		if err := q.complete(cnpgIngressWaitResult{ID: unrelated.ID, Code: cnpgIngressWaitOK, ValidUntil: &unrelated.Deadline}); err != nil {
			t.Fatal(err)
		}
		if err := <-otherWaiter; err != nil {
			t.Fatal(err)
		}
		last := pullCNPGIngressTestTicket(t, q)
		if last.ID == first.ID || last.ID == second.ID || !reflect.DeepEqual(last.Intent, &intent) || !last.Deadline.Equal(until) {
			t.Fatalf("final retry did not preserve the caller's input and deadline: %+v", last)
		}
		time.Sleep(5 * time.Second)
		if err := q.complete(lost); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("expired result after reclaim: %v", err)
		}
		result := cnpgIngressWaitResult{ID: last.ID, Code: cnpgIngressWaitOK, ValidUntil: &last.Deadline}
		if err := q.complete(result); err != nil {
			t.Fatalf("slow final observation did not finish: %v", err)
		}
		if err := <-waiter; err != nil {
			t.Fatal(err)
		}
		if err := q.complete(result); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("duplicate result: %v", err)
		}
		assertCNPGIngressQueueEmpty(t, q)
	})
}

func TestCNPGIngressWaitRetryExhaustionAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newCNPGIngressWaitQueue(t.Context())
		intent := networkIntentFixture()
		until := time.Now().Add(workloaddelivery.MaxDeploymentPrepareDuration)
		waiter := startCNPGQueuedWorkloadWait(t.Context(), q, intent, until)
		var ticket *cnpgIngressWaitTicket
		var previous time.Duration
		for i := 0; i < cnpgIngressWaitAttempts; i++ {
			ticket = pullCNPGIngressTestTicket(t, q)
			window := time.Until(ticket.Deadline)
			if window <= previous || ticket.Deadline.After(until) {
				t.Fatalf("retry %d window did not grow within the caller deadline: %s", i, window)
			}
			previous = window
			time.Sleep(window)
		}
		if err := <-waiter; !errors.Is(err, dborderowner.ErrUnavailable) || !time.Now().Equal(until) {
			t.Fatalf("exhausted retry deadline: %v at %s, want %s", err, time.Now(), until)
		}
		if ticket, err := q.pull(t.Context()); ticket != nil || err != nil {
			t.Fatalf("expired request returned to queue: %+v, %v", ticket, err)
		}
		assertCNPGIngressQueueEmpty(t, q)

		request, cancel := context.WithCancel(t.Context())
		defer cancel()
		waiter = startCNPGQueuedWorkloadWait(request, q, intent, time.Now().Add(workloaddelivery.MaxPrepareDuration))
		ticket = pullCNPGIngressTestTicket(t, q)
		time.Sleep(time.Until(ticket.Deadline))
		cancel()
		if ticket, err := q.pull(t.Context()); ticket != nil || err != nil {
			t.Fatalf("cancelled request returned to queue: %+v, %v", ticket, err)
		}
		if err := <-waiter; !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("cancel after attempt expired: %v", err)
		}
		assertCNPGIngressQueueEmpty(t, q)
	})
}

func TestCNPGIngressWaitControllerRequiresNewExactWorkloadObservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		intent := networkIntentFixture()
		until := time.Now().Add(5 * time.Second)
		evidenceExpiry := time.Now().Add(800 * time.Millisecond)
		workload := &cnpgWorkloadNetwork{namespaceUID: intent.NamespaceUID, sequence: 1,
			observed: map[string]cnpgIngressObservation{intent.name(): {until: evidenceExpiry, sequence: 1}},
			changed:  make(chan struct{}), wake: make(chan store.Address, 1)}
		q := newCNPGIngressWaitQueue(t.Context())
		waiter := startCNPGQueuedWorkloadWait(t.Context(), q, intent, until)
		ticket := cnpgIngressRoundTrip(t, pullCNPGIngressTestTicket(t, q))
		resolved := make(chan cnpgIngressWaitResult, 1)
		go func() { resolved <- resolveCNPGIngressWait(t.Context(), *ticket, workload, nil) }()

		select {
		case got := <-workload.wake:
			if got != intent.address() {
				t.Fatalf("queued wrong controller address: %v", got)
			}
		case result := <-resolved:
			t.Fatalf("controller resolved without refreshing: %+v", result)
		}
		wrong := intent
		wrong.Scope.Revision = "5"
		workload.publish(wrong, cnpgIngressObservation{until: evidenceExpiry, sequence: 2})
		synctest.Wait()
		select {
		case result := <-resolved:
			t.Fatalf("controller used old observation or wrong revision: %+v", result)
		default:
		}
		workload.publish(intent, cnpgIngressObservation{until: evidenceExpiry, sequence: 3})
		result := cnpgIngressRoundTrip(t, <-resolved)
		if result.ID != ticket.ID || result.Code != cnpgIngressWaitOK || result.ValidUntil == nil || !result.ValidUntil.Equal(evidenceExpiry) {
			t.Fatalf("result did not carry the fresh observation deadline: %+v", result)
		}
		if err := q.complete(result); err != nil {
			t.Fatal(err)
		}
		if err := <-waiter; err != nil {
			t.Fatal(err)
		}
	})
}

func TestCNPGIngressWaitMigrationWireAndExactWitness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		network, _ := migrationNetworkFixture(t, 0)
		q := newCNPGIngressWaitQueue(t.Context())
		waiter := make(chan error, 1)
		go func() { waiter <- q.migration(t.Context(), network.Lease, network.Witness) }()
		ticket := cnpgIngressRoundTrip(t, pullCNPGIngressTestTicket(t, q))
		if ticket.Intent != nil || ticket.Lease == nil || *ticket.Lease != network.Lease ||
			ticket.Witness == nil || *ticket.Witness != network.Witness || ticket.Deadline.After(network.Lease.ExpiresAt) {
			t.Fatalf("migration wire lost exact public coordinates: %+v", ticket)
		}
		controller := newNativeJobMigrationNetwork(&cnpgNetworkKubernetes{namespaceUID: network.targetNamespaceUID()})
		bad := *ticket
		mismatch := *ticket.Witness
		mismatch.AuditID = uuid.NewString()
		bad.Witness = &mismatch
		if result := resolveCNPGIngressWait(t.Context(), bad, nil, controller); result.Code != cnpgIngressWaitDenied ||
			result.ValidUntil != nil || len(controller.wake) != 0 {
			t.Fatalf("invalid witness reached the controller reconciler: %+v", result)
		}
		bad = *ticket
		intent := networkIntentFixture()
		bad.Intent = &intent
		if result := resolveCNPGIngressWait(t.Context(), bad, nil, controller); result.Code != cnpgIngressWaitDenied {
			t.Fatalf("ambiguous ticket: %+v", result)
		}
		bad = *ticket
		bad.Deadline = time.Now()
		if result := resolveCNPGIngressWait(t.Context(), bad, nil, controller); result.Code != cnpgIngressWaitDenied ||
			result.ValidUntil != nil || len(controller.wake) != 0 {
			t.Fatalf("expired ticket reached the controller reconciler: %+v", result)
		}

		controller.publish(network, time.Now().Add(-time.Second), workloadfederation.ErrApprovalDenied)
		resolved := make(chan cnpgIngressWaitResult, 1)
		go func() { resolved <- resolveCNPGIngressWait(t.Context(), *ticket, nil, controller) }()
		select {
		case <-controller.wake:
		case result := <-resolved:
			t.Fatalf("controller used old migration result: %+v", result)
		}
		synctest.Wait()
		other := network
		other.Witness.AuditID = uuid.NewString()
		controller.publish(other, time.Now(), nil)
		result := <-resolved
		if result.Code != cnpgIngressWaitDenied || result.ValidUntil != nil {
			t.Fatalf("controller accepted different migration witness: %+v", result)
		}
		if err := q.complete(result); err != nil {
			t.Fatal(err)
		}
		if err := <-waiter; !errors.Is(err, workloadfederation.ErrApprovalDenied) {
			t.Fatalf("migration denial unavailable to the business caller: %v", err)
		}
	})
}

func startCNPGQueuedWorkloadWait(ctx context.Context, q *cnpgIngressWaitQueue, intent cnpgNetworkIntent, until time.Time) <-chan error {
	result := make(chan error, 1)
	go func() { result <- q.workload(ctx, intent, until) }()
	return result
}

func pullCNPGIngressTestTicket(t *testing.T, q *cnpgIngressWaitQueue) *cnpgIngressWaitTicket {
	t.Helper()
	ticket, err := q.pull(t.Context())
	if err != nil || ticket == nil {
		t.Fatalf("pull: %+v, %v", ticket, err)
	}
	return ticket
}

func assertCNPGIngressQueueEmpty(t *testing.T, q *cnpgIngressWaitQueue) {
	t.Helper()
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.pending) != 0 || q.waiting.Len() != 0 || len(q.issued) != 0 {
		t.Fatalf("queue retained %d pending, %d available and %d issued entries", len(q.pending), q.waiting.Len(), len(q.issued))
	}
}

func cnpgIngressRoundTrip[T any](t *testing.T, value T) T {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var decoded T
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}
