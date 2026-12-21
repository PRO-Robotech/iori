// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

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

	t.Run("open metadata reader rechecks forced row security", func(t *testing.T) {
		ctx := t.Context()
		config := owner.pool.Config()
		config.AfterConnect = nil
		config.ConnConfig.User = "iori_database_order_fixture_metadata_login"
		boundary := &publicationAuthorityWAL{WALAuthority: wal}
		reader, err := OpenMetadataReader(ctx, config, owner.config, boundary)
		providerTestError(t, err, nil)
		t.Cleanup(reader.Close)
		operatorConfig := config.ConnConfig.Copy()
		operatorConfig.User = "iori_dl01_admin"
		operator, err := pgx.ConnectConfig(ctx, operatorConfig)
		providerTestError(t, err, nil)
		t.Cleanup(func() { _ = operator.Close(context.Background()) })

		assertRead := func(t *testing.T, want error) {
			t.Helper()
			boundary.confirmed = store.WALApproval{}
			got, approval, err := reader.store.readProviderOrder(t.Context(), order.Key, publishedMetadata)
			providerTestError(t, err, want)
			if want != nil {
				if got != (Order{}) || approval != (store.WALApproval{}) {
					t.Fatalf("rejected metadata read returned publication data or WAL approval: %+v, %+v", got, approval)
				}
				return
			}
			if got.Accepted.Key != order.Key || got.Publication == nil || *got.Publication != publication ||
				approval.Generation != 41 || approval != boundary.confirmed {
				t.Fatalf("metadata read did not return the confirmed publication and WAL approval: %+v, %+v", got, approval)
			}
		}
		assertRead(t, nil)
		t.Run("orders without forced row security", func(t *testing.T) {
			_, err := operator.Exec(t.Context(), `ALTER TABLE iori_db_order.orders NO FORCE ROW LEVEL SECURITY`)
			providerTestError(t, err, nil)
			t.Cleanup(func() {
				if _, err := operator.Exec(context.Background(), `ALTER TABLE iori_db_order.orders FORCE ROW LEVEL SECURITY`); err != nil {
					t.Error(err)
				}
			})
			assertRead(t, ErrUnavailable)
		})
		assertRead(t, nil)
	})
}
