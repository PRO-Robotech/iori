// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestCNPGKindWriterFenceSharesDurableIntervalAcrossAPIReplicas(t *testing.T) {
	f := newCNPGKindStateFixture(t, "iori_cnpg_writer_fence_test", "iori_cnpg_fence_test_other")
	const installation = "iori-mvp"
	ctx := t.Context()
	logical := sha256.Sum256([]byte("exact infrastructure protection"))
	if id, from, until, err := f.uncertain.ConfirmCNPGKindWriterFence(ctx, installation, logical); !errors.Is(err, ErrWALAuthorityUnavailable) ||
		id != "" || !from.IsZero() || !until.IsZero() {
		t.Fatal("returned a signing interval without WAL confirmation")
	}
	var committed string
	if err := f.admin.QueryRow(ctx, `SELECT interval_id::text FROM iori.cnpg_kind_writer_fence_intervals WHERE installation_id = $1`, installation).Scan(&committed); err != nil {
		t.Fatalf("expected an interval whose WAL acknowledgement could be lost: %v", err)
	}

	type result struct {
		id    string
		since time.Time
		until time.Time
		err   error
	}
	confirmFromReplicas := func() result {
		t.Helper()
		results := make(chan result, 2)
		var replicas sync.WaitGroup
		for _, replica := range []*Store{f.first, f.second} {
			replicas.Go(func() {
				id, since, until, err := replica.ConfirmCNPGKindWriterFence(ctx, installation, logical)
				results <- result{id, since, until, err}
			})
		}
		replicas.Wait()
		one, two := <-results, <-results
		if one.err != nil || two.err != nil || one != two || one.until.Sub(one.since) != 2*time.Minute {
			t.Fatalf("inconsistent WAL-confirmed API replicas: %+v %+v", one, two)
		}
		return one
	}
	if existing := confirmFromReplicas(); existing.id != committed {
		t.Fatalf("confirmed a different interval after a lost WAL acknowledgement: %v", existing)
	}
	if _, _, _, err := f.foreign.ConfirmCNPGKindWriterFence(ctx, installation, logical); !hasSQLState(err, "42501") {
		t.Fatalf("foreign login could reserve the fence: %v", err)
	}
	if _, _, _, err := f.first.ConfirmCNPGKindWriterFence(ctx, "foreign-installation", logical); !errors.Is(err, ErrCNPGKindWriterFenceConflict) {
		t.Fatalf("API reserved a fence in another installation: %v", err)
	}
	for _, sql := range []string{"DELETE FROM iori.cnpg_kind_writer_fences",
		"SELECT snapshot_sha256 FROM iori.cnpg_kind_writer_fences",
		"SELECT interval_id FROM iori.cnpg_kind_writer_fence_intervals",
		"UPDATE iori.cnpg_kind_writer_fence_intervals SET interval_id = gen_random_uuid()"} {
		if _, err := f.first.pool.Exec(ctx, sql); !imageImportPrivilegeDenied(err) {
			t.Fatalf("API login directly accessed the fence table: %v", err)
		}
	}

	setOldDeadline := func(remaining time.Duration) time.Time {
		t.Helper()
		deadline := time.Now().Add(remaining).UTC().Truncate(time.Microsecond)
		if _, err := f.admin.Exec(ctx, `UPDATE iori.cnpg_kind_writer_fence_intervals
			SET active_since = $2::timestamptz - interval '2 minutes', valid_until = $2::timestamptz
			WHERE interval_id = $1::uuid`, committed, deadline); err != nil {
			t.Fatal(err)
		}
		return deadline
	}
	beforeWindow := setOldDeadline(90 * time.Second)
	if existing := confirmFromReplicas(); existing.id != committed || !existing.until.Equal(beforeWindow) {
		t.Fatalf("fence changed before its renewal window: %+v", existing)
	}
	overlapEnd := setOldDeadline(70 * time.Second)
	changed := sha256.Sum256([]byte("changed VWC"))
	if _, _, _, err := f.first.ConfirmCNPGKindWriterFence(ctx, installation, changed); !errors.Is(err, ErrCNPGKindWriterFenceConflict) {
		t.Fatalf("changed protection touched the original interval in its renewal window: %v", err)
	}
	renewed := confirmFromReplicas()
	if renewed.id == "" || renewed.id == committed || !renewed.since.Before(overlapEnd) || !renewed.until.After(overlapEnd) {
		t.Fatalf("exact protection failed to obtain an overlapping interval: %+v", renewed)
	}
	assertReservationCount(t, f.admin, 2, `SELECT count(*) FROM iori.cnpg_kind_writer_fence_intervals`)
	var oldStart, oldEnd time.Time
	if err := f.admin.QueryRow(ctx, `SELECT active_since, valid_until
		FROM iori.cnpg_kind_writer_fence_intervals WHERE interval_id = $1::uuid`, committed).Scan(&oldStart, &oldEnd); err != nil ||
		!oldEnd.Equal(overlapEnd) || !oldStart.Equal(overlapEnd.Add(-2*time.Minute)) {
		t.Fatalf("renewal altered a previously confirmed interval: %s %s %v", oldStart, oldEnd, err)
	}

	reservationFixtureExec(t, f.admin, `UPDATE iori.cnpg_kind_writer_fence_intervals
		SET active_since = active_since - interval '5 minutes', valid_until = valid_until - interval '5 minutes'`)
	if _, _, _, err := f.first.ConfirmCNPGKindWriterFence(ctx, installation, changed); !errors.Is(err, ErrCNPGKindWriterFenceConflict) {
		t.Fatalf("changed protection enrolled after all intervals expired: %v", err)
	}
	if after := confirmFromReplicas(); after.id == "" || after.id == renewed.id || after.id == committed {
		t.Fatalf("exact protection failed to obtain a new interval after expiry: %+v", after)
	}
	assertReservationCount(t, f.admin, 3, `SELECT count(*) FROM iori.cnpg_kind_writer_fence_intervals`)
}
