// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestPublishAtomicallySupersedesExactManagedScope(t *testing.T) {
	old := fixtureBinding(1)
	neighbor := inAccount(fixtureBinding(2), old)
	neighbor.Address.ApplicationID = old.Address.ApplicationID
	neighbor.Address.ProjectID = old.Address.ProjectID
	tenant := Tenant{AccountID: 41, ProjectID: 75}
	initial := mustUpsert(t, mustUpsert(t, New(), old, tenant), neighbor, tenant)

	replacement := replacementFixture(old, 901)
	replacement.Gateway.UID = fixtureUID(902)
	replacement.GatewayGeneration = 1
	replacement.DeploymentUID = fixtureUID(903)

	original := storedRegistry(t, initial, "initial")
	current := original
	verifications, writes := 0, 0
	store := registryStoreFixture{
		read: func(context.Context) (kubeobserve.ObservationRegistryRecord, error) { return current, nil },
		cas: func(_ context.Context, before kubeobserve.ObservationRegistryRecord, after string) error {
			writes++
			if !matchesStoredRegistry(before, original) || verifications != 1 {
				t.Fatalf("replacement CAS used a different snapshot or unverified observation")
			}
			next, err := Decode([]byte(after))
			if err != nil {
				t.Fatal(err)
			}
			if retired := next.data.Revoked[old.Digest]; retired != recordFor(old).routeStamp {
				t.Fatalf("wrong tombstone: %+v", retired)
			}
			for _, want := range []kubeobserve.ManagedHTTPSAccessLogBinding{replacement, neighbor} {
				got, ok := lookup(next, want)
				if !ok || got.ManagedHTTPSAccessLogBinding != want || got.Tenant != tenant {
					t.Fatalf("route or tenant changed: %+v, present=%v", got, ok)
				}
			}
			if _, ok := lookup(next, old); ok || len(next.data.Revoked) != 1 {
				t.Fatal("old route still active or unrelated route retired")
			}
			assertTenant(t, next, old, tenant)
			current = storedRegistry(t, next, "replacement")
			return nil
		},
	}
	confirm := func(context.Context) error { verifications++; return nil }
	if err := Publish(t.Context(), store, replacement, confirm); err != nil {
		t.Fatal(err)
	}
	if err := Publish(t.Context(), store, replacement, confirm); err != nil {
		t.Fatalf("repeat replacement: %v", err)
	}
	old.Revision.Revision = replacement.Revision.Revision + 1
	if err := Publish(t.Context(), store, old, confirm); !errors.Is(err, ErrStale) {
		t.Fatalf("replayed superseded digest: %v", err)
	}
	if writes != 1 || verifications != 2 {
		t.Fatalf("writes = %d, verifications = %d", writes, verifications)
	}
}

func TestPublishRejectsSupersessionWithoutExactCurrentIdentity(t *testing.T) {
	old := fixtureBinding(1)
	initial, _ := publish(t, New(), old)
	for _, test := range []struct {
		name    string
		change  func(*kubeobserve.ManagedHTTPSAccessLogBinding)
		confirm error
		want    error
	}{
		{
			name: "same assignment",
			change: func(candidate *kubeobserve.ManagedHTTPSAccessLogBinding) {
				candidate.Revision = old.Revision
			},
			want: ErrStale,
		},
		{
			name: "decreased assignment revision",
			change: func(candidate *kubeobserve.ManagedHTTPSAccessLogBinding) {
				candidate.Revision.Generation++
				candidate.Revision.Revision = old.Revision.Revision - 1
			},
			want: ErrStale,
		},
		{
			name: "changed targets at the same generation",
			change: func(candidate *kubeobserve.ManagedHTTPSAccessLogBinding) {
				candidate.Revision.TargetsDigest = "sha256:" + strings.Repeat("b", 64)
			},
			want: ErrStale,
		},
		{
			name: "same UID with a new digest",
			change: func(candidate *kubeobserve.ManagedHTTPSAccessLogBinding) {
				candidate.HTTPRoute.UID = old.HTTPRoute.UID
			},
			want: ErrConflict,
		},
		{
			name: "same digest with a new UID",
			change: func(candidate *kubeobserve.ManagedHTTPSAccessLogBinding) {
				candidate.Digest = old.Digest
			},
			want: ErrConflict,
		},
		{
			name: "new Kubernetes name",
			change: func(candidate *kubeobserve.ManagedHTTPSAccessLogBinding) {
				candidate.HTTPRoute.Name = "different-route"
			},
			want: ErrConflict,
		},
		{
			name: "different environment claiming the same objects",
			change: func(candidate *kubeobserve.ManagedHTTPSAccessLogBinding) {
				candidate.Address.EnvironmentID = fixtureBinding(2).Address.EnvironmentID
			},
			want: ErrConflict,
		},
		{
			name: "same Gateway UID with an older generation",
			change: func(candidate *kubeobserve.ManagedHTTPSAccessLogBinding) {
				candidate.GatewayGeneration--
			},
			want: ErrStale,
		},
		{
			name:    "live observation pending",
			confirm: kubeobserve.ErrManagedHTTPSPending,
			want:    kubeobserve.ErrManagedHTTPSPending,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := replacementFixture(old, 901)
			if test.change != nil {
				test.change(&candidate)
			}
			verifications := 0
			store := registryStoreFixture{
				read: func(context.Context) (kubeobserve.ObservationRegistryRecord, error) {
					return storedRegistry(t, initial, "initial"), nil
				},
				cas: func(context.Context, kubeobserve.ObservationRegistryRecord, string) error {
					t.Fatal("invalid replacement attempted a durable mutation")
					return nil
				},
			}
			err := Publish(t.Context(), store, candidate, func(context.Context) error {
				verifications++
				if test.confirm == nil {
					t.Fatal("incompatible registry transition reached live verification")
				}
				return test.confirm
			})
			if !errors.Is(err, test.want) || (verifications == 1) != (test.confirm != nil) {
				t.Fatalf("replacement result = %v, verifications = %d", err, verifications)
			}
			if _, ok := lookup(initial, old); !ok || len(initial.data.Revoked) != 0 {
				t.Fatal("old binding was retired on the input snapshot")
			}
		})
	}
}

func TestPublishRechecksSupersessionAfterRegistryConflict(t *testing.T) {
	old := fixtureBinding(1)
	initial, tenant := publish(t, New(), old)
	candidate := replacementFixture(old, 901)

	moreRecent := old
	moreRecent.Revision.Revision++
	moreRecent.GatewayGeneration++
	candidate.GatewayGeneration = moreRecent.GatewayGeneration
	neighbor := fixtureBinding(2)
	concurrent, _ := publish(t, mustUpsert(t, initial, moreRecent, tenant), neighbor)
	newer := replacementFixture(moreRecent, 902)
	newer.Revision.Revision = candidate.Revision.Revision + 1
	newerRegistry, err := concurrent.mergeVerified(newer)
	if err != nil {
		t.Fatal(err)
	}

	closed := errors.New("assignment changed")
	for _, test := range []struct {
		name          string
		conflictState *Registry
		recheck       error
		verifications int
		writes        int
		want          error
	}{
		{name: "fresh predecessor and unrelated write", conflictState: concurrent, verifications: 2, writes: 2},
		{name: "authority changed on retry", conflictState: concurrent, recheck: closed, verifications: 2, writes: 1, want: closed},
		{name: "newer route won the CAS", conflictState: newerRegistry, verifications: 1, writes: 1, want: ErrStale},
	} {
		t.Run(test.name, func(t *testing.T) {
			verifications, writes := 0, 0
			current := storedRegistry(t, initial, "one")
			store := registryStoreFixture{
				read: func(context.Context) (kubeobserve.ObservationRegistryRecord, error) { return current, nil },
				cas: func(_ context.Context, before kubeobserve.ObservationRegistryRecord, after string) error {
					writes++
					if !matchesStoredRegistry(before, current) || verifications != writes {
						t.Fatal("CAS attempt did not use the newly verified snapshot")
					}
					if writes == 1 {
						current = storedRegistry(t, test.conflictState, "two")
						return kubeobserve.ErrObservationRegistryConflict
					}
					next, err := Decode([]byte(after))
					if err != nil {
						t.Fatal(err)
					}
					if next.data.Revoked[old.Digest] != recordFor(moreRecent).routeStamp {
						t.Fatal("retry retired a binding from a stale registry snapshot")
					}
					if _, ok := lookup(next, neighbor); !ok {
						t.Fatal("retry overwrote the unrelated concurrent publication")
					}
					current = storedRegistry(t, next, "three")
					return nil
				},
			}
			err := Publish(t.Context(), store, candidate, func(context.Context) error {
				verifications++
				if verifications > 1 {
					return test.recheck
				}
				return nil
			})
			if !errors.Is(err, test.want) || writes != test.writes || verifications != test.verifications {
				t.Fatalf("replacement = %v, writes = %d, verifications = %d", err, writes, verifications)
			}
			if test.want != nil && current.JSON != string(encode(t, test.conflictState)) {
				t.Fatal("failed retry changed the registry")
			}
		})
	}
}

func replacementFixture(old kubeobserve.ManagedHTTPSAccessLogBinding, id int) kubeobserve.ManagedHTTPSAccessLogBinding {
	old.Digest = fixtureDigest(id)
	old.HTTPRoute.UID = fixtureUID(id)
	old.HTTPRouteGeneration = 1
	old.Revision.Revision += 3
	return old
}

func storedRegistry(t *testing.T, registry *Registry, version kubeobserve.ResourceVersion) kubeobserve.ObservationRegistryRecord {
	t.Helper()
	return kubeobserve.ObservationRegistryRecord{
		UID: kubeobserve.UID(fixtureUID(100)), ResourceVersion: version, JSON: string(encode(t, registry)),
	}
}

func matchesStoredRegistry(got, want kubeobserve.ObservationRegistryRecord) bool {
	return got.UID == want.UID && got.ResourceVersion == want.ResourceVersion && got.JSON == want.JSON
}
