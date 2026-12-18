// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

type providerProbeWAL struct {
	store.WALAuthority
	confirmed bool
	reject    bool
}

func (w *providerProbeWAL) Confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	w.confirmed = true
	if w.reject {
		return store.ErrWALAuthorityUnavailable
	}
	return w.WALAuthority.Confirm(ctx, approval, boundary)
}

func TestDatabaseProviderProbeWriterPostgres(t *testing.T) {
	owner, peer, verifiers, wal, scope := effectFenceFixture(t)
	ctx := t.Context()
	if _, err := OpenEffectFence(ctx, owner, verifiers); err != nil {
		t.Fatal(err)
	}
	boundary := &providerProbeWAL{WALAuthority: wal}
	owner.wal = boundary
	if err := owner.ConfirmProviderWriter(ctx, scope); err != nil || !boundary.confirmed {
		t.Fatalf("enrolled writer did not confirm its read-only boundary: %v", err)
	}
	boundary.reject = true
	if err := owner.ConfirmProviderWriter(ctx, scope); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("writer accepted without WAL confirmation: %v", err)
	}
	boundary.reject = false
	if err := owner.ConfirmProviderWriter(ctx, peer.config.Scope); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("writer accepted a foreign scope: %v", err)
	}
	if err := peer.ConfirmProviderWriter(ctx, peer.config.Scope); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("registry login without effect rights was accepted: %v", err)
	}

	config := owner.pool.Config()
	config.AfterConnect = nil
	config.ConnConfig.User = "iori_database_order_fixture_metadata_login"
	reader, err := OpenMetadataReader(ctx, config, owner.config, wal)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := reader.store.ConfirmProviderWriter(ctx, scope); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("metadata login satisfied writer readiness: %v", err)
	}
	config.ConnConfig.User = "iori_dl01_admin"
	operator, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer operator.Close()
	if _, err := operator.Exec(ctx, `REVOKE INSERT (cnpg_attempt_id) ON iori_db_order.effect_dispatches FROM iori_db_order_effect_runtime`); err != nil {
		t.Fatal(err)
	}
	if err := owner.ConfirmProviderWriter(ctx, scope); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("writer accepted after revoking a required column grant: %v", err)
	}
	if _, err := operator.Exec(ctx, `GRANT INSERT (cnpg_attempt_id) ON iori_db_order.effect_dispatches TO iori_db_order_effect_runtime`); err != nil {
		t.Fatal(err)
	}
	if _, err := operator.Exec(ctx, `ALTER TABLE iori_db_order.effect_plans NO FORCE ROW LEVEL SECURITY`); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenEffectFence(ctx, owner, verifiers); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("effect fence accepted drift in its isolation policy: %v", err)
	}
	if err := owner.ConfirmProviderWriter(ctx, scope); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("provider writer accepted drift in its isolation policy: %v", err)
	}
	var orders int
	if err := operator.QueryRow(ctx, `SELECT count(*) FROM iori_db_order.orders`).Scan(&orders); err != nil || orders != 0 {
		t.Fatalf("probe left registry orders behind: %d, %v", orders, err)
	}
}
