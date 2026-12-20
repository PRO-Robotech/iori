//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/store"
)

type cnpgNetworkObserverTransport struct {
	allowed bool
	seen    []string
	next    http.RoundTripper
}

func (tr *cnpgNetworkObserverTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	tr.seen = append(tr.seen, r.Method)
	if !tr.allowed && r.Method != http.MethodGet {
		return nil, errors.New("write from database delivery")
	}
	return tr.next.RoundTrip(r)
}

func networkControllerFixture(t *testing.T) (*cnpgWorkloadNetwork, cnpgNetworkIntent, *cnpgNetworkKubeFixture, *cnpgNetworkObserverTransport) {
	t.Helper()
	intent := networkIntentFixture()
	kube, fake := newNetworkKubeFixture(t, intent)
	log := &cnpgNetworkObserverTransport{allowed: true, next: fake}
	kube.client.Transport = log
	m := &cnpgWorkloadNetwork{kube: kube, observed: make(map[string]cnpgIngressObservation),
		wake: make(chan store.Address, 8), done: make(chan struct{}), changed: make(chan struct{})}
	m.page = func(_ context.Context, after store.Address) ([]store.Address, error) {
		if after != (store.Address{}) {
			return nil, nil
		}
		return []store.Address{intent.address()}, nil
	}
	m.desired = func(_ context.Context, a store.Address) ([]cnpgNetworkIntent, error) {
		if a != intent.address() {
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

func TestCNPGNetworkDeliveryNeverCreatesOrChangesPolicies(t *testing.T) {
	m, intent, fake, log := networkControllerFixture(t)
	wait := func() error { return m.awaitIngress(t.Context(), intent, time.Now().Add(40*time.Millisecond)) }
	log.allowed = false
	if err := wait(); err == nil || len(log.seen) != 0 || fake.object != nil || len(m.wake) != 1 || <-m.wake != intent.address() {
		t.Fatalf("unconfirmed request reached Kubernetes: %v %v", err, log.seen)
	}
	log.allowed = true
	m.sweep(t.Context(), store.Address{})
	if len(fake.mutations) != 1 || fake.object == nil {
		t.Fatalf("no autonomous creation %v", fake.mutations)
	}
	log.allowed, log.seen = false, nil
	if err := wait(); err != nil {
		t.Fatal(err)
	}
	fake.expired = true
	if err := wait(); err == nil {
		t.Fatal("delivered during admission guard drift")
	}
	fake.expired = false
	fake.object.Metadata.ResourceVersion = "209"
	if err := wait(); err == nil {
		t.Fatal("unobserved resource version was accepted")
	}
	if len(log.seen) == 0 || slices.ContainsFunc(log.seen, func(s string) bool { return s != http.MethodGet }) || len(fake.mutations) != 1 {
		t.Fatalf("delivery attempted a write or dry run: %v", log.seen)
	}
}

func TestCNPGWorkloadNetworkRecoversFromWALWithoutLaunchRequest(t *testing.T) {
	m, intent, fake, _ := networkControllerFixture(t)
	if after := m.sweep(t.Context(), store.Address{}); after != intent.address() || fake.object == nil || len(m.wake) != 0 {
		t.Fatal("startup did not discover the first admission page")
	}
	m.sweep(t.Context(), intent.address())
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
	next.page = func(context.Context, store.Address) ([]store.Address, error) { return nil, dborderowner.ErrUnavailable }
	current := next.desired
	next.desired = func(context.Context, store.Address) ([]cnpgNetworkIntent, error) {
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
	next.desired = func(context.Context, store.Address) ([]cnpgNetworkIntent, error) { return nil, nil }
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
	m.reconcileAddress(t.Context(), intent.address(), nil)
	if !slices.Equal(fake.mutations, []string{"POST", "PUT"}) || len(m.observed) != 0 || fake.object == nil || len(fake.object.Spec.Ingress) != 0 {
		t.Fatal("permission withdrawn between apply and confirmation was published")
	}
	other := intent.address()
	other.EnvironmentID = "ien-0123456789abcdefh"
	m.desired = func(context.Context, store.Address) ([]cnpgNetworkIntent, error) {
		return []cnpgNetworkIntent{intent}, nil
	}
	m.reconcileAddress(t.Context(), other, nil)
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
