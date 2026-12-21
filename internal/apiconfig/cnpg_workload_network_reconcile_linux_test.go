//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

type cnpgNetworkObserverTransport struct {
	mu                   sync.Mutex
	failList, failDelete bool
	seen                 []string
	deliveryCalls        atomic.Int32
	next                 http.RoundTripper
}

type cnpgNetworkDeliveryContextKey struct{}

func (tr *cnpgNetworkObserverTransport) fromDelivery(ctx context.Context) bool {
	if ctx.Value(cnpgNetworkDeliveryContextKey{}) != true {
		return false
	}
	tr.deliveryCalls.Add(1)
	return true
}

func (tr *cnpgNetworkObserverTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	tr.mu.Lock()
	tr.seen = append(tr.seen, r.Method)
	tr.mu.Unlock()
	if tr.fromDelivery(r.Context()) {
		return nil, errors.New("Kubernetes request from database delivery")
	}
	if (tr.failList && r.Method == http.MethodGet && r.URL.Path == cnpgNetworkPolicyPath) || (tr.failDelete && r.Method == http.MethodDelete) {
		return nil, errors.New("simulated Kubernetes failure")
	}
	return tr.next.RoundTrip(r)
}

func networkControllerFixture(t *testing.T) (*cnpgWorkloadNetwork, cnpgNetworkIntent, *cnpgNetworkKubeFixture, *cnpgNetworkObserverTransport) {
	t.Helper()
	intent := networkIntentFixture()
	kube, fake := newNetworkKubeFixture(t, intent)
	log := &cnpgNetworkObserverTransport{next: fake}
	kube.client.Transport = log
	credentials := kube.credentials
	kube.credentials = func(ctx context.Context) (string, error) {
		if log.fromDelivery(ctx) {
			return "", errors.New("Kubernetes credentials requested by database delivery")
		}
		return credentials(ctx)
	}
	m := &cnpgWorkloadNetwork{kube: kube, namespaceUID: kube.namespaceUID, observed: make(map[string]cnpgIngressObservation),
		wake: make(chan store.Address, 8), done: make(chan struct{}), changed: make(chan struct{})}
	m.page = func(_ context.Context, after store.Address) ([]cnpgNetworkCandidate, error) {
		if after != (store.Address{}) {
			return nil, nil
		}
		return []cnpgNetworkCandidate{{address: intent.address()}}, nil
	}
	m.desired = func(_ context.Context, candidate cnpgNetworkCandidate) ([]cnpgNetworkIntent, error) {
		if candidate.address != intent.address() {
			return nil, dborderowner.ErrDenied
		}
		return []cnpgNetworkIntent{intent}, nil
	}
	m.verify = func(_ context.Context, got cnpgNetworkIntent) (time.Time, error) {
		if !reflect.DeepEqual(got, intent) {
			return time.Time{}, dborderowner.ErrDenied
		}
		return time.Now().Add(time.Second), nil
	}
	return m, intent, fake, log
}

func startCNPGIngressWait(t *testing.T, m *cnpgWorkloadNetwork, intent cnpgNetworkIntent, timeout time.Duration) <-chan error {
	t.Helper()
	ctx := context.WithValue(t.Context(), cnpgNetworkDeliveryContextKey{}, true)
	result := make(chan error, 1)
	go func() {
		result <- m.awaitIngress(ctx, intent, time.Now().Add(timeout))
	}()
	return result
}

func TestCNPGNetworkDeliveryNeverReadsKubernetes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, intent, fake, log := networkControllerFixture(t)
		wait := func() <-chan error { return startCNPGIngressWait(t, m, intent, 40*time.Millisecond) }
		if err := <-wait(); !errors.Is(err, dborderowner.ErrUnavailable) || len(log.seen) != 0 ||
			fake.object != nil || len(m.wake) != 1 || <-m.wake != intent.address() {
			t.Fatalf("unconfirmed request reached Kubernetes: %v %v", err, log.seen)
		}
		m.forgetHint(intent.address())
		m.sweep(t.Context(), store.Address{})
		if len(fake.mutations) != 1 || fake.object == nil {
			t.Fatalf("no autonomous creation %v", fake.mutations)
		}
		log.seen = nil
		if err := <-wait(); !errors.Is(err, dborderowner.ErrUnavailable) || len(log.seen) != 0 {
			t.Fatalf("repeated delivery accepted an old receipt or contacted Kubernetes: %v %v", err, log.seen)
		}

		fake.expired = true
		duringDrift := wait()
		synctest.Wait()
		m.sweep(t.Context(), store.Address{})
		if err := <-duringDrift; !errors.Is(err, dborderowner.ErrUnavailable) ||
			len(m.observed) != 0 || len(fake.object.Spec.Ingress) != 0 {
			t.Fatalf("admission guard drift left a receipt or an open policy: %v", err)
		}
		fake.expired = false
		m.sweep(t.Context(), store.Address{})
		fake.object.Metadata.ResourceVersion = "209"
		log.seen = nil
		if err := <-wait(); !errors.Is(err, dborderowner.ErrUnavailable) || len(log.seen) != 0 {
			t.Fatalf("unobserved resource version was accepted or read by delivery: %v %v", err, log.seen)
		}
		revalidated := wait()
		synctest.Wait()
		m.sweep(t.Context(), store.Address{})
		if err := <-revalidated; err != nil || m.observed[intent.name()].version != "209" {
			t.Fatalf("changed resource version was not revalidated by the controller: %v", err)
		}
		if calls := log.deliveryCalls.Load(); calls != 0 {
			t.Fatalf("delivery reached Kubernetes credentials or transport %d times", calls)
		}
	})
}

func TestCNPGNetworkDeliveryWaitsForFreshReconciliationForEachRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, intent, _, log := networkControllerFixture(t)
		started, release := make(chan struct{}, 1), make(chan struct{})
		desired := m.desired
		m.desired = func(ctx context.Context, candidate cnpgNetworkCandidate) ([]cnpgNetworkIntent, error) {
			started <- struct{}{}
			select {
			case <-release:
				return desired(ctx, candidate)
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		live, stop := context.WithCancel(t.Context())
		m.stopping = live.Done()
		go m.run(live)
		defer func() {
			stop()
			<-m.done
		}()
		nextCheck := func() {
			t.Helper()
			select {
			case <-started:
			case <-time.After(250 * time.Millisecond):
				t.Fatal("address hint did not start a reconciliation")
			}
		}
		nextCheck()
		results := make([]<-chan error, 8)
		for i := range results {
			results[i] = startCNPGIngressWait(t, m, intent, time.Second)
		}
		synctest.Wait()
		release <- struct{}{}
		nextCheck()
		synctest.Wait()
		for _, result := range results {
			select {
			case err := <-result:
				t.Fatalf("accepted a reconciliation that was already in flight: %v", err)
			default:
			}
		}
		release <- struct{}{}
		for _, result := range results {
			if err := <-result; err != nil {
				t.Fatalf("fresh reconciliation did not serve concurrent requests: %v", err)
			}
		}
		synctest.Wait()
		if len(started) != 0 {
			t.Fatal("concurrent requests did not coalesce into one recheck")
		}
		replay := startCNPGIngressWait(t, m, intent, time.Second)
		nextCheck()
		synctest.Wait()
		select {
		case err := <-replay:
			t.Fatalf("new request reused the earlier result: %v", err)
		default:
		}
		stop()
		if err := <-replay; !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("stopped controller authorized delivery: %v", err)
		}
		if calls := log.deliveryCalls.Load(); calls != 0 {
			t.Fatalf("delivery reached Kubernetes credentials or transport %d times", calls)
		}
	})
}

func TestCNPGNetworkDeliveryRequiresExactUnexpiredConfirmation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, intent, _, log := networkControllerFixture(t)
		changed := intent
		changed.Bindings = slices.Clone(intent.Bindings)
		changed.Bindings[0].Selector.Version = "v2"
		other := startCNPGIngressWait(t, m, changed, 40*time.Millisecond)
		synctest.Wait()
		m.sweep(t.Context(), store.Address{})
		if _, ok := m.observed[intent.name()]; !ok {
			t.Fatal("controller did not confirm the original binding")
		}
		if err := <-other; !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("different database version accepted the original confirmation: %v", err)
		}

		expired := startCNPGIngressWait(t, m, intent, 40*time.Millisecond)
		synctest.Wait()
		// Simulate delivery being scheduled after a newer result expired.
		m.mu.Lock()
		observation := m.observed[intent.name()]
		m.sequence++
		observation.sequence, observation.until = m.sequence, time.Now()
		m.mu.Unlock()
		m.publish(intent, observation)
		if err := <-expired; !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("expired controller confirmation was accepted: %v", err)
		}
		if calls := log.deliveryCalls.Load(); calls != 0 {
			t.Fatalf("delivery reached Kubernetes credentials or transport %d times", calls)
		}
	})
}

func TestCNPGWorkloadNetworkRecoversFromWALWithoutLaunchRequest(t *testing.T) {
	m, intent, fake, _ := networkControllerFixture(t)
	if after := m.sweep(t.Context(), store.Address{}); after != intent.address() || fake.object == nil || len(m.wake) != 0 {
		t.Fatal("startup did not discover the first admission page")
	}
	tr := m.kube.client.Transport.(*cnpgNetworkObserverTransport)
	tr.seen = nil
	m.sweep(t.Context(), intent.address())
	if !slices.Equal(tr.seen, []string{"GET", "GET", "GET", "GET", "POST"}) {
		t.Fatalf("expected LIST, guard and rule reads and one admission dry run, got %v", tr.seen)
	}
	if !slices.Equal(fake.mutations, []string{"POST"}) {
		t.Fatalf("changed stable object %v", fake.mutations)
	}
	// Losing all process state and the policy must not lose the desired state.
	fake.object = nil
	next, _, _, _ := networkControllerFixture(t)
	next.kube = m.kube
	next.sweep(t.Context(), store.Address{})
	if fake.object == nil || !slices.Equal(fake.mutations, []string{"POST", "POST"}) {
		t.Fatal("missing policy not restored after restart")
	}
	// An annotation cannot authorize itself. A broken scan also must not
	// suppress checks of grants that already exist.
	next.page = func(context.Context, store.Address) ([]cnpgNetworkCandidate, error) {
		return nil, dborderowner.ErrUnavailable
	}
	current := next.desired
	next.desired = func(context.Context, cnpgNetworkCandidate) ([]cnpgNetworkIntent, error) {
		return nil, dborderowner.ErrUnavailable
	}
	next.sweep(t.Context(), store.Address{})
	if len(next.observed) != 0 || fake.object == nil || len(fake.object.Spec.Ingress) != 0 {
		t.Fatal("kept access while the source was unavailable")
	}
	next.desired = current
	next.sweep(t.Context(), store.Address{})
	if len(next.observed) != 1 || len(fake.object.Spec.Ingress) != 1 {
		t.Fatal("failed to reestablish validated access")
	}
	next.desired = func(context.Context, cnpgNetworkCandidate) ([]cnpgNetworkIntent, error) { return nil, nil }
	next.sweep(t.Context(), store.Address{})
	if fake.object != nil || len(next.observed) != 0 || !slices.Equal(fake.mutations, []string{"POST", "POST", "PUT", "PUT", "DELETE"}) {
		t.Fatalf("did not revoke exact grant: %v", fake.mutations)
	}
}

func TestCNPGNetworkRechecksAuthorityAfterCreation(t *testing.T) {
	m, intent, fake, _ := networkControllerFixture(t)
	var count int
	m.verify = func(context.Context, cnpgNetworkIntent) (time.Time, error) {
		count++
		if count > 1 {
			return time.Time{}, dborderowner.ErrDenied
		}
		return time.Now().Add(time.Second), nil
	}
	m.reconcileAddress(t.Context(), cnpgNetworkCandidate{address: intent.address()}, nil)
	if !slices.Equal(fake.mutations, []string{"POST", "PUT"}) || len(m.observed) != 0 || fake.object == nil || len(fake.object.Spec.Ingress) != 0 {
		t.Fatal("permission withdrawn between apply and confirmation was published")
	}
	other := intent.address()
	other.EnvironmentID = "ien-0123456789abcdefh"
	m.desired = func(context.Context, cnpgNetworkCandidate) ([]cnpgNetworkIntent, error) {
		return []cnpgNetworkIntent{intent}, nil
	}
	m.reconcileAddress(t.Context(), cnpgNetworkCandidate{address: other}, nil)
	if count != 2 {
		t.Fatal("candidate from another address reached authorization")
	}
}

func TestCNPGNetworkScopePreservesLargeRevisionAndIdentity(t *testing.T) {
	intent := networkIntentFixture()
	s := intent.Scope
	plan := &effectreadback.WorkloadPlan{ClusterID: s.ClusterID, ComponentID: s.ComponentID, NamespaceUID: s.NamespaceUID,
		ServiceAccountUID: s.ServiceAccountUID, ProfileID: s.ProfileID, ProfileDigest: s.ProfileDigest, LaunchPlanDigest: s.LaunchPlanDigest}
	plan.Scope.Address = intent.address()
	plan.Scope.AssignmentGeneration, plan.Scope.SpecRevision = 1, 1<<53+1
	s.Revision = "9007199254740993"
	if got := cnpgNetworkScope(s.InstallationID, s.VaultNamespace, plan); got != s {
		t.Fatalf("scope lost coordinates %+v", got)
	}
}

func TestCNPGNetworkLosingListClosesKnownPolicies(t *testing.T) {
	m, intent, fake, log := networkControllerFixture(t)
	m.sweep(t.Context(), store.Address{})
	log.failList = true
	m.sweep(t.Context(), store.Address{})
	if m.synced || len(m.observed) != 0 || fake.object == nil || len(fake.object.Spec.Ingress) != 0 {
		t.Fatal("list failure kept a known policy open")
	}
	log.failList = false
	m.sweep(t.Context(), intent.address())
	if !m.synced || len(fake.object.Spec.Ingress) != 1 || !slices.Equal(fake.mutations, []string{"POST", "PUT", "PUT"}) {
		t.Fatal("lost access after the API recovered")
	}
}

func TestCNPGNetworkNoReplacementOnUnconfirmedWithdrawal(t *testing.T) {
	m, intent, fake, log := networkControllerFixture(t)
	m.sweep(t.Context(), store.Address{})
	next := intent
	next.Scope.Revision = "5"
	m.desired = func(context.Context, cnpgNetworkCandidate) ([]cnpgNetworkIntent, error) {
		return []cnpgNetworkIntent{next}, nil
	}
	authorized := false
	m.verify = func(context.Context, cnpgNetworkIntent) (time.Time, error) {
		authorized = true
		return time.Time{}, dborderowner.ErrDenied
	}
	log.failDelete = true
	m.sweep(t.Context(), store.Address{})
	if authorized || len(m.observed) != 0 || fake.object == nil || len(fake.object.Spec.Ingress) != 0 ||
		!slices.Equal(fake.mutations, []string{"POST", "PUT"}) || len(m.existing(intent.address())) != 1 {
		t.Fatal("replacement authorized before the old grant was withdrawn")
	}
	m.reconcileAddress(t.Context(), cnpgNetworkCandidate{address: intent.address()}, m.existing(intent.address()))
	if authorized {
		t.Fatal("notification bypassed failed revocation")
	}
}

func TestCNPGFailedListRetainsEarlierPagesForClosureOnly(t *testing.T) {
	m, first, _, _ := networkControllerFixture(t)
	second := first
	second.Scope.Revision = "9"
	if known := m.pendingClosure([]cnpgNetworkIntent{first}); len(known) != 1 || m.synced {
		t.Fatal("cold restart discarded a partial list or enabled writes")
	}
	if known := m.pendingClosure([]cnpgNetworkIntent{first, second}); len(known) != 2 || m.synced || len(m.observed) != 0 {
		t.Fatal("partial discovery authorized access or lost prior closure state")
	}
}

func TestCNPGNetworkDispatchPrioritizesReplicaHintsAndUsesScannedAdmissions(t *testing.T) {
	m, intent, _, _ := networkControllerFixture(t)
	pending := make(map[store.Address][]cnpgNetworkIntent)
	candidates := make(map[store.Address]cnpgNetworkCandidate)
	for i := range 32 {
		a := intent.address()
		a.EnvironmentID = fmt.Sprintf("ien-%017d", i)
		pending[a] = nil
		candidates[a] = cnpgNetworkCandidate{address: a, admission: &workloadplans.DeploymentPodAdmission{PodUID: a.EnvironmentID}}
	}
	started := make(chan cnpgNetworkCandidate, 33)
	release := make(chan struct{}, 33)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	m.desired = func(ctx context.Context, c cnpgNetworkCandidate) ([]cnpgNetworkIntent, error) {
		started <- c
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, nil
	}
	done := make(chan struct{})
	go func() { m.dispatch(ctx, pending, candidates); close(done) }()
	read := func() cnpgNetworkCandidate {
		select {
		case c := <-started:
			return c
		case <-ctx.Done():
			t.Fatal("dispatch stalled")
		}
		return cnpgNetworkCandidate{}
	}
	for range 4 {
		c := read()
		if c.admission == nil || c.admission.PodUID != c.address.EnvironmentID {
			t.Fatal("lost WAL candidate")
		}
	}
	for range 16 {
		m.notify(intent.address())
	}
	if len(m.wake) != 1 {
		t.Fatal("replicas did not coalesce")
	}
	release <- struct{}{}
	if next := read(); next.address != intent.address() || next.admission != nil {
		t.Fatal("new deployment queued behind the full page")
	}
	close(release)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("dispatch did not finish")
	}
	if len(started) != 28 || len(m.queued) != 0 || len(pending) != 0 {
		t.Fatal("missed or duplicated work")
	}
}
