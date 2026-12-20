// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/iori/internal/store"
)

type publicationAuthorityWAL struct {
	store.WALAuthority
	confirmed store.WALApproval
	reject    bool
}

func (w *publicationAuthorityWAL) Open(ctx context.Context, primary store.Primary) (store.WALApproval, error) {
	approval, err := w.WALAuthority.Open(ctx, primary)
	if err == nil {
		approval.Generation = 41
	}
	return approval, err
}

func (w *publicationAuthorityWAL) Confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	w.confirmed = approval
	if w.reject {
		return store.ErrWALAuthorityUnavailable
	}
	return w.WALAuthority.Confirm(ctx, approval, boundary)
}

func TestFindProviderPublicationConfirmsExactWALPostgres(t *testing.T) {
	owner, peer, _, wal, scope := effectFenceFixture(t)
	ctx := t.Context()
	owner.config.EnvironmentScoped = true
	owner.config.Vault.Namespace = scope.openBaoNamespace()
	owner.config.VerifyResources = func(context.Context, ResourceAttestation, []byte) (ProofVerification, error) {
		return fixtureProofVerification(true)
	}
	owner.config.VerifyPublication = func(context.Context, PublicationAttestation, []byte) (ProofVerification, error) {
		return fixtureProofVerification(true)
	}
	order := acceptEffectOrder(t, owner, scope, "publication", 100)
	boundary := &publicationAuthorityWAL{WALAuthority: wal}
	owner.wal = boundary
	if got, approval, err := owner.FindProviderPublication(ctx, order.Key); !errors.Is(err, ErrNotFound) || got != (Order{}) ||
		approval != (store.WALApproval{}) || boundary.confirmed.Generation != 41 {
		t.Fatalf("unpublished order produced a result or skipped WAL: %+v, %+v, %v", got, approval, err)
	}
	assertInitial := func(expected error) {
		t.Helper()
		boundary.confirmed = store.WALApproval{}
		got, approval, err := owner.FindInitialBindingOrder(ctx, order.Key)
		if !errors.Is(err, expected) || boundary.confirmed.Generation != 41 {
			t.Fatalf("initial binding: expected %v with WAL confirmation, got %v, %+v", expected, err, boundary.confirmed)
		}
		if expected != nil {
			if got != (Order{}) || approval != (store.WALApproval{}) {
				t.Fatal("exposed an ineligible initial binding")
			}
			return
		}
		if got.Accepted.Key != order.Key || got.Accepted.AttemptID != order.AttemptID || got.Accepted.DecisionID != order.DecisionID ||
			got.Resources == nil || got.Publication != nil || approval != boundary.confirmed {
			t.Fatal("lost initial binding or its WAL approval")
		}
	}
	assertInitial(ErrNotFound)
	resources := Resources{ClusterID: owner.config.ClusterID, NamespaceUID: owner.config.NamespaceUID,
		DatabaseClusterUID: effectTestUID(110), DatabaseUID: effectTestUID(111), RuntimeRoleUID: effectTestUID(112)}
	attested := ResourceAttestation{Key: order.Key, AttemptID: order.AttemptID, Resources: resources}
	guard := fixtureOrderWriteGuard()
	guard.enrollment = fixtureOpenBaoEnrollment()
	if _, err := owner.pinResources(ctx, attested, []byte("fixture"), guard); err != nil {
		t.Fatal(err)
	}
	assertInitial(nil)
	boundary.reject = true
	assertInitial(ErrUnavailable)
	boundary.reject = false
	binding, err := owner.ExpectedBinding(order.Key)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := owner.publish(ctx, PublicationAttestation{ResourceAttestation: attested, Binding: binding,
		Vault: owner.config.Vault, Enrollment: guard.enrollment}, []byte("fixture"), guard)
	if err != nil {
		t.Fatal(err)
	}
	assertInitial(ErrNotFound)
	boundary.confirmed = store.WALApproval{}
	if got, approval, err := owner.FindProviderPublication(ctx, order.Key); err != nil || got.Publication == nil || *got.Publication != publication ||
		approval.Generation != 41 || approval != boundary.confirmed {
		t.Fatalf("read did not return the confirmed publication and WAL approval: %+v, %+v, %v", got, approval, err)
	}
	boundary.reject = true
	boundary.confirmed = store.WALApproval{}
	if got, approval, err := owner.FindProviderPublication(ctx, order.Key); !errors.Is(err, ErrUnavailable) || got != (Order{}) ||
		approval != (store.WALApproval{}) || boundary.confirmed.Generation != 41 {
		t.Fatalf("rejected WAL yielded publication data: %+v, %+v, %v", got, approval, err)
	}
	foreign := Key{Scope: peer.config.Scope, RequestID: order.Key.RequestID}
	if got, approval, err := owner.FindInitialBindingOrder(ctx, foreign); !errors.Is(err, ErrDenied) || got != (Order{}) || approval != (store.WALApproval{}) {
		t.Fatal("initial binding reader accepted a neighboring scope")
	}
	if got, approval, err := owner.FindProviderPublication(ctx, foreign); !errors.Is(err, ErrDenied) || got != (Order{}) || approval != (store.WALApproval{}) {
		t.Fatalf("reader accepted a neighboring scope: %+v, %+v, %v", got, approval, err)
	}
}
