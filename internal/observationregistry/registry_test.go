// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestRouteLookupRequiresCompleteMatchingEvidence(t *testing.T) {
	binding := fixtureBinding(1)
	other := fixtureBinding(2)
	empty := New()
	current, tenant := publish(t, empty, binding)
	current, _ = publish(t, current, other)
	if _, ok := lookup(empty, binding); ok {
		t.Fatal("publishing changed the original snapshot")
	}
	route, ok := lookup(current, binding)
	if !ok || route.ManagedHTTPSAccessLogBinding != binding || route.Tenant != tenant {
		t.Fatalf("lookup = %+v, %v", route, ok)
	}
	base := []string{binding.Digest, binding.Gateway.Namespace, binding.Gateway.Name, binding.HTTPRoute.Namespace, binding.HTTPRoute.Name}
	mismatch := []string{other.Digest, other.Gateway.Namespace, other.Gateway.Name, other.HTTPRoute.Namespace, other.HTTPRoute.Name}
	for index := range base {
		fields := append([]string(nil), base...)
		fields[index] = mismatch[index]
		if _, ok := current.LookupRoute(fields[0], fields[1], fields[2], fields[3], fields[4]); ok {
			t.Fatalf("lookup accepted a mismatched key at index %d", index)
		}
	}
	repeat, err := current.Upsert(binding, tenant)
	if err != nil || repeat != current {
		t.Fatalf("identical Upsert changed snapshot: %v", err)
	}
	if _, ok := current.LookupTenant(binding.Address.AccountID, other.Address.ApplicationID); ok {
		t.Fatal("tenant lookup accepted a cross-Account substitution")
	}
}

func TestTenantReservationSurvivesRevocationAndReload(t *testing.T) {
	first := fixtureBinding(1)
	anotherApp := inAccount(fixtureBinding(2), first)
	anotherAccount := fixtureBinding(3)
	firstTenant := Tenant{AccountID: 41, ProjectID: 75}
	registry, err := New().Upsert(first, firstTenant)
	if err != nil {
		t.Fatal(err)
	}
	registry, err = registry.Revoke(first.Digest, first.HTTPRoute.UID, first.Revision)
	if err != nil {
		t.Fatal(err)
	}
	registry = roundTrip(t, registry)
	if _, ok := lookup(registry, first); ok {
		t.Fatal("retired route authorized after reload")
	}
	assertTenant(t, registry, first, firstTenant)

	registry, second := publish(t, registry, anotherApp)
	if second != (Tenant{AccountID: 41, ProjectID: 76}) {
		t.Fatalf("same Account allocated tenant %+v", second)
	}
	registry, third := publish(t, registry, anotherAccount)
	if third != (Tenant{AccountID: 42, ProjectID: 1}) {
		t.Fatalf("new Account allocated tenant %+v", third)
	}
	assertTenant(t, registry, first, firstTenant)

	changedProject := inAccount(fixtureBinding(8), first)
	changedProject.Address.ApplicationID = first.Address.ApplicationID
	changedProject.Address.ProjectID = "different-project"
	if _, err := registry.TenantForVerified(changedProject); !errors.Is(err, ErrConflict) {
		t.Fatalf("reassigned Iori Project accepted: %v", err)
	}

	for _, tc := range []struct {
		name    string
		binding kubeobserve.ManagedHTTPSAccessLogBinding
		pair    Tenant
	}{
		{"same pair for a different Application", inAccount(fixtureBinding(4), first), firstTenant},
		{"same numeric Account for a different Account", fixtureBinding(5), Tenant{AccountID: 41, ProjectID: 90}},
		{"same Account with a different numeric Account", inAccount(fixtureBinding(6), first), Tenant{AccountID: 43, ProjectID: 80}},
		{"existing Application with a different pair", anotherApp, Tenant{AccountID: 41, ProjectID: 91}},
		{"zero Account number", fixtureBinding(7), Tenant{AccountID: 0, ProjectID: 90}},
		{"zero Project number", fixtureBinding(7), Tenant{AccountID: 43, ProjectID: 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if next, err := registry.Upsert(tc.binding, tc.pair); next != nil || err == nil {
				t.Fatalf("invalid reservation accepted: %v", err)
			}
		})
	}
}

func TestTenantAllocationExhaustion(t *testing.T) {
	active := fixtureBinding(1)
	maximum := Tenant{AccountID: math.MaxUint32, ProjectID: math.MaxUint32}
	registry, err := New().Upsert(active, maximum)
	if err != nil {
		t.Fatal(err)
	}
	for _, binding := range []kubeobserve.ManagedHTTPSAccessLogBinding{fixtureBinding(2), inAccount(fixtureBinding(3), active)} {
		if tenant, err := registry.TenantForVerified(binding); tenant != (Tenant{}) || !errors.Is(err, ErrTenantExhausted) {
			t.Fatalf("allocation overflow = %+v, %v", tenant, err)
		}
	}
	if got, err := registry.TenantForVerified(active); err != nil || got != maximum {
		t.Fatalf("existing maximum tenant = %+v, %v", got, err)
	}
}

func TestRouteVersionsAndRetirementFence(t *testing.T) {
	binding := fixtureBinding(1)
	registry, tenant := publish(t, New(), binding)
	newer := binding
	newer.GatewayGeneration += 3
	newer.HTTPRouteGeneration += 1
	newer.Revision.Revision += 5
	registry = mustUpsert(t, registry, newer, tenant)
	registry = roundTrip(t, registry)

	conflictingDigest := newer
	conflictingDigest.Revision.TargetsDigest = "sha256:" + strings.Repeat("b", 64)
	regressedGateway := newer
	regressedGateway.GatewayGeneration--
	regressedAssignment := newer
	regressedAssignment.Revision.Generation++
	regressedAssignment.Revision.Revision--
	for _, replay := range []kubeobserve.ManagedHTTPSAccessLogBinding{binding, conflictingDigest, regressedGateway, regressedAssignment} {
		if next, err := registry.Upsert(replay, tenant); next != nil || !errors.Is(err, ErrStale) {
			t.Fatalf("non-monotonic observation replaced active version: %v", err)
		}
	}

	current := newer
	current.GatewayGeneration++
	registry = mustUpsert(t, registry, current, tenant)
	current.Revision.Generation += 3
	current.Revision.TargetsDigest = "sha256:" + strings.Repeat("c", 64)
	registry = mustUpsert(t, registry, current, tenant)
	if next, err := registry.Revoke(current.Digest, current.HTTPRoute.UID, newer.Revision); next != nil || !errors.Is(err, ErrStale) {
		t.Fatalf("revoked a newer assignment with an older fence: %v", err)
	}
	if next, err := registry.Revoke(current.Digest, fixtureUID(900), current.Revision); next != nil || !errors.Is(err, ErrStale) {
		t.Fatalf("revoked by a different route UID: %v", err)
	}

	replacement := current
	replacement.Digest = fixtureDigest(900)
	replacement.HTTPRoute.UID = fixtureUID(900)
	replacement.HTTPRouteGeneration = 1
	replacement.Revision.Revision += 5
	if next, err := registry.Upsert(replacement, tenant); next != nil || !errors.Is(err, ErrConflict) {
		t.Fatalf("replaced an active route UID: %v", err)
	}
	retired, err := registry.Revoke(current.Digest, current.HTTPRoute.UID, current.Revision)
	if err != nil {
		t.Fatal(err)
	}
	retired = roundTrip(t, retired)
	if _, err := retired.TenantForVerified(current); !errors.Is(err, ErrStale) {
		t.Fatalf("retired observation received a publication proposal: %v", err)
	}
	for _, replay := range []kubeobserve.ManagedHTTPSAccessLogBinding{current, binding} {
		if next, err := retired.Upsert(replay, tenant); next != nil || !errors.Is(err, ErrStale) {
			t.Fatalf("retired digest was replayable: %v", err)
		}
	}
	sameRevision := replacement
	sameRevision.Revision = current.Revision
	if next, err := retired.Upsert(sameRevision, tenant); next != nil || !errors.Is(err, ErrStale) {
		t.Fatalf("replacement accepted a retired assignment version: %v", err)
	}
	sameUID := replacement
	sameUID.HTTPRoute.UID = current.HTTPRoute.UID
	if next, err := retired.Upsert(sameUID, tenant); next != nil || !errors.Is(err, ErrConflict) {
		t.Fatalf("replacement reused retired route UID: %v", err)
	}
	active := mustUpsert(t, retired, replacement, tenant)
	if next, err := active.Revoke(current.Digest, current.HTTPRoute.UID, current.Revision); err != nil || next != active {
		t.Fatalf("retirement retry changed active route: %v", err)
	}
	if _, ok := lookup(active, current); ok {
		t.Fatal("previous digest authorized a delayed entry")
	}
	if _, ok := lookup(active, replacement); !ok {
		t.Fatal("new lifetime could not be resolved")
	}
}

func TestSupersededGatewayCannotBeReintroduced(t *testing.T) {
	first := fixtureBinding(1)
	registry, tenant := publish(t, New(), first)
	retire := func(binding kubeobserve.ManagedHTTPSAccessLogBinding) {
		t.Helper()
		next, err := registry.Revoke(binding.Digest, binding.HTTPRoute.UID, binding.Revision)
		if err != nil {
			t.Fatal(err)
		}
		registry = next
	}
	retire(first)
	second := first
	second.Digest = fixtureDigest(2)
	second.HTTPRoute.UID = fixtureUID(900)
	second.Gateway.UID = fixtureUID(901)
	second.GatewayGeneration = 1
	second.Revision.Revision += 3
	registry = mustUpsert(t, registry, second, tenant)
	retire(second)
	registry = roundTrip(t, registry)

	third := second
	third.Digest = fixtureDigest(3)
	third.HTTPRoute.UID = fixtureUID(902)
	third.Gateway = first.Gateway
	third.GatewayGeneration = first.GatewayGeneration + 1
	third.Revision.Revision += 3
	if next, err := registry.Upsert(third, tenant); next != nil || !errors.Is(err, ErrStale) {
		t.Fatalf("superseded Gateway UID returned after reload: %v", err)
	}
}

func TestRegistryRejectsScopeAndActiveObjectSubstitutions(t *testing.T) {
	active := fixtureBinding(1)
	registry, tenant := publish(t, New(), active)
	for _, change := range []func(*kubeobserve.ManagedHTTPSAccessLogBinding){
		func(next *kubeobserve.ManagedHTTPSAccessLogBinding) { next.Gateway.UID = fixtureUID(800) },
		func(next *kubeobserve.ManagedHTTPSAccessLogBinding) { next.HTTPRoute.UID = fixtureUID(801) },
		func(next *kubeobserve.ManagedHTTPSAccessLogBinding) { next.NamespaceUID = fixtureUID(802) },
		func(next *kubeobserve.ManagedHTTPSAccessLogBinding) { next.DeploymentUID = fixtureUID(803) },
		func(next *kubeobserve.ManagedHTTPSAccessLogBinding) {
			next.Address.ApplicationID = fixtureBinding(3).Address.ApplicationID
		},
		func(next *kubeobserve.ManagedHTTPSAccessLogBinding) {
			next.Address.EnvironmentID = fixtureBinding(3).Address.EnvironmentID
		},
		func(next *kubeobserve.ManagedHTTPSAccessLogBinding) { next.Address.ProjectID = "other-project" },
		func(next *kubeobserve.ManagedHTTPSAccessLogBinding) { next.Gateway.Name = "other-gateway" },
	} {
		candidate := active
		change(&candidate)
		candidate.Revision.Revision++
		if next, err := registry.Upsert(candidate, tenant); next != nil || !errors.Is(err, ErrConflict) {
			t.Fatalf("active binding accepted substituted evidence: %+v, %v", candidate, err)
		}
	}
	other := fixtureBinding(2)
	other.HTTPRoute.UID = active.HTTPRoute.UID
	if next, err := registry.Upsert(other, Tenant{AccountID: 2, ProjectID: 1}); next != nil || !errors.Is(err, ErrConflict) {
		t.Fatalf("accepted an active HTTPRoute UID for a different Account: %v", err)
	}
	wrongNamespace := active
	wrongNamespace.HTTPRoute.Namespace = other.Address.AccountID
	if _, err := registry.TenantForVerified(wrongNamespace); !errors.Is(err, ErrInvalid) {
		t.Fatalf("accepted an HTTPRoute in a different Account: %v", err)
	}
}

func TestStrictWireSnapshot(t *testing.T) {
	empty := encode(t, New())
	const emptyV1 = `{"version":1,"tenants":{},"routes":{},"revoked":{}}`
	if string(empty) != emptyV1+"\n" {
		t.Fatalf("initial ConfigMap payload = %s", empty)
	}
	first := fixtureBinding(1)
	active, _ := publish(t, New(), first)
	valid := string(encode(t, active))
	for _, tc := range []struct{ name, malformed string }{
		{"missing registry", ""},
		{"missing section", `{"version":1,"tenants":{},"routes":{}}`},
		{"null section", strings.Replace(emptyV1, `"tenants":{}`, `"tenants":null`, 1)},
		{"unknown field", strings.Replace(emptyV1, `"version":1`, `"version":1,"extra":false`, 1)},
		{"wrong case", strings.Replace(emptyV1, `"version":1`, `"Version":1`, 1)},
		{"case alias", strings.Replace(emptyV1, `"version":1`, `"version":1,"Version":1`, 1)},
		{"unsupported version", strings.Replace(emptyV1, `"version":1`, `"version":2`, 1)},
		{"second object", emptyV1 + "{}"},
		{"duplicate escaped key", strings.Replace(emptyV1, `"version":1`, `"version":1,"ver\u0073ion":1`, 1)},
		{"duplicate nested key", strings.Replace(valid, `"project_number":1`, `"project_number":1,"project_number":1`, 1)},
		{"numeric string", strings.Replace(valid, `"project_number":1`, `"project_number":"1"`, 1)},
		{"numeric overflow", strings.Replace(valid, `"project_number":1`, `"project_number":4294967296`, 1)},
		{"duplicate digest", strings.Replace(valid, `"routes":{`, fmt.Sprintf(`"routes":{"%s":null,`, first.Digest), 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := Decode([]byte(tc.malformed)); got != nil || err == nil {
				t.Fatalf("malformed registry accepted: %v", err)
			}
		})
	}

	var pretty bytes.Buffer
	if err := json.Indent(&pretty, encode(t, active), "", "  "); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Decode(pretty.Bytes())
	if err != nil || string(encode(t, reloaded)) != valid {
		t.Fatalf("normalized encoding differs or is unavailable: %v", err)
	}
}

func TestDecodeRejectsAnInconsistentSnapshot(t *testing.T) {
	active := fixtureBinding(1)
	registry, _ := publish(t, New(), active)
	for _, tc := range []struct {
		name   string
		mutate func(*document)
	}{
		{"missing tenant reservation", func(d *document) { clear(d.Tenants) }},
		{"wrong Project reservation", func(d *document) {
			key := tenantKey(active.Address.AccountID, active.Address.ApplicationID)
			d.Tenants[key] = reservation{ProjectID: "another", Tenant: d.Tenants[key].Tenant}
		}},
		{"digest active and revoked", func(d *document) {
			d.Revoked[active.Digest] = d.Routes[active.Digest].routeStamp
		}},
		{"same active HTTPRoute lifetime assigned twice", func(d *document) {
			d.Routes[fixtureDigest(2)] = d.Routes[active.Digest]
		}},
		{"stale active lifetime", func(d *document) {
			recent := d.Routes[active.Digest].routeStamp
			recent.RouteUID = fixtureUID(900)
			recent.Revision.Revision++
			d.Revoked[fixtureDigest(2)] = recent
		}},
		{"numeric tenant also allocated to another Application", func(d *document) {
			key := tenantKey(active.Address.AccountID, active.Address.ApplicationID)
			otherKey := tenantKey(active.Address.AccountID, fixtureBinding(2).Address.ApplicationID)
			d.Tenants[otherKey] = d.Tenants[key]
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var snapshot document
			if err := json.Unmarshal(encode(t, registry), &snapshot); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&snapshot)
			wire, err := json.Marshal(snapshot)
			if err != nil {
				t.Fatal(err)
			}
			if loaded, err := Decode(wire); loaded != nil || err == nil {
				t.Fatalf("inconsistent registry accepted: %v", err)
			}
		})
	}
}

func TestBoundedRegistryCapacityAndStableEncoding(t *testing.T) {
	const environments = 320
	registry := New()
	reverse := New()
	for index := 1; index <= environments; index++ {
		binding := fixtureBinding(index)
		registry = mustUpsert(t, registry, binding, Tenant{AccountID: uint32(index), ProjectID: 1})
	}
	for index := environments; index > 0; index-- {
		binding := fixtureBinding(index)
		reverse = mustUpsert(t, reverse, binding, Tenant{AccountID: uint32(index), ProjectID: 1})
	}
	wire := encode(t, registry)
	t.Logf("%d distinct environments and tenants use %d of %d registry bytes", environments, len(wire), MaxBytes)
	if !bytes.Equal(wire, encode(t, reverse)) {
		t.Fatal("encoding depends on insertion order")
	}
	reloaded := roundTrip(t, registry)
	for index := 1; index <= environments; index++ {
		binding := fixtureBinding(index)
		tenant := Tenant{AccountID: uint32(index), ProjectID: 1}
		got, ok := lookup(reloaded, binding)
		if !ok || got.Tenant != tenant {
			t.Fatalf("route %d = %+v, %v", index, got.Tenant, ok)
		}
	}
	padding := append(wire, bytes.Repeat([]byte{' '}, MaxBytes-len(wire))...)
	if loaded, err := Decode(padding); loaded != nil || !errors.Is(err, ErrTooLarge) {
		t.Fatalf("accepted wire snapshot at the exclusive byte cap: %v", err)
	}

	// Build near the limit with the same valid records. Isolate the size limit
	// from validation and route collisions, then try one live mutation.
	populate := func(size int) document {
		data := New().data
		for index := 1; index <= size; index++ {
			binding := fixtureBinding(index)
			data.Routes[binding.Digest] = recordFor(binding)
			address := binding.Address
			data.Tenants[tenantKey(address.AccountID, address.ApplicationID)] = reservation{
				ProjectID: address.ProjectID, Tenant: Tenant{AccountID: uint32(index), ProjectID: 1},
			}
		}
		return data
	}
	lo, hi := environments, environments*5
	for lo+1 < hi {
		mid := (lo + hi) / 2
		raw, err := json.Marshal(populate(mid))
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) < MaxBytes {
			lo = mid
		} else {
			hi = mid
		}
	}
	full, err := checked(populate(lo))
	if err != nil {
		t.Fatal(err)
	}
	before := encode(t, full)
	binding := fixtureBinding(hi)
	if next, err := full.Upsert(binding, Tenant{AccountID: uint32(hi), ProjectID: 1}); next != nil || !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized update was accepted: %v", err)
	}
	if !bytes.Equal(before, encode(t, full)) {
		t.Fatal("failed update changed the registry")
	}
}

func fixtureBinding(index int) kubeobserve.ManagedHTTPSAccessLogBinding {
	account := fmt.Sprintf("account-%04d", index)
	base := index * 10
	return kubeobserve.ManagedHTTPSAccessLogBinding{
		Digest: fixtureDigest(index), InstallationID: "installation-lab", ClusterID: "cluster-lab", ComponentID: "web",
		Address: kubeobserve.RouteReferenceAddress{
			AccountID: account, ProjectID: fmt.Sprintf("project-%04d", index),
			ApplicationID: fmt.Sprintf("iap-%017d", index), EnvironmentID: fmt.Sprintf("ien-%017d", index),
		},
		NamespaceUID: fixtureUID(base), DeploymentUID: fixtureUID(base + 1),
		Gateway:           kubeobserve.RouteReferenceObject{Namespace: account, Name: fmt.Sprintf("gateway-%04d", index), UID: fixtureUID(base + 2)},
		HTTPRoute:         kubeobserve.RouteReferenceObject{Namespace: account, Name: fmt.Sprintf("route-%04d", index), UID: fixtureUID(base + 3)},
		GatewayGeneration: 2, HTTPRouteGeneration: 4,
		Revision: kubeobserve.ManagedHTTPSRevision{Generation: 2, Revision: 7, TargetsDigest: "sha256:" + strings.Repeat("a", 64)},
	}
}

func fixtureUID(index int) string {
	return fmt.Sprintf("10000000-0000-4000-8000-%012d", index)
}

func fixtureDigest(index int) string {
	return fmt.Sprintf("%064x", index)
}

func inAccount(binding, account kubeobserve.ManagedHTTPSAccessLogBinding) kubeobserve.ManagedHTTPSAccessLogBinding {
	binding.Address.AccountID = account.Address.AccountID
	binding.HTTPRoute.Namespace = account.HTTPRoute.Namespace
	binding.Gateway.Namespace = account.Gateway.Namespace
	binding.NamespaceUID = account.NamespaceUID
	return binding
}

func lookup(r *Registry, binding kubeobserve.ManagedHTTPSAccessLogBinding) (Route, bool) {
	return r.LookupRoute(binding.Digest, binding.Gateway.Namespace, binding.Gateway.Name, binding.HTTPRoute.Namespace, binding.HTTPRoute.Name)
}

func publish(t *testing.T, r *Registry, binding kubeobserve.ManagedHTTPSAccessLogBinding) (*Registry, Tenant) {
	t.Helper()
	tenant, err := r.TenantForVerified(binding)
	if err != nil {
		t.Fatal(err)
	}
	return mustUpsert(t, r, binding, tenant), tenant
}

func mustUpsert(t *testing.T, r *Registry, binding kubeobserve.ManagedHTTPSAccessLogBinding, tenant Tenant) *Registry {
	t.Helper()
	next, err := r.Upsert(binding, tenant)
	if err != nil {
		t.Fatal(err)
	}
	return next
}

func assertTenant(t *testing.T, r *Registry, binding kubeobserve.ManagedHTTPSAccessLogBinding, expected Tenant) {
	t.Helper()
	got, ok := r.LookupTenant(binding.Address.AccountID, binding.Address.ApplicationID)
	if !ok || got != expected {
		t.Fatalf("tenant = %+v, %v, want %+v", got, ok, expected)
	}
}

func encode(t *testing.T, r *Registry) []byte {
	t.Helper()
	data, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func roundTrip(t *testing.T, r *Registry) *Registry {
	t.Helper()
	wire := encode(t, r)
	loaded, err := Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wire, encode(t, loaded)) {
		t.Fatal("encoding changed on reload")
	}
	return loaded
}
