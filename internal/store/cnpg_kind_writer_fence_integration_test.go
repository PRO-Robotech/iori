// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"sync"
	"testing"
	"time"
)

func TestCNPGKindWriterFenceSharesDurableIntervalAcrossAPIReplicas(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	const installation, db, login, other = "iori-mvp", "iori_cnpg_writer_fence_test", "iori_api", "iori_cnpg_fence_test_other"
	ctx := t.Context()
	cluster := reservationFixturePool(t, socket, "iori_dl01_admin", "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, "CREATE DATABASE "+db)
	reservationFixtureExec(t, cluster, "CREATE ROLE "+login+" LOGIN")
	reservationFixtureExec(t, cluster, "CREATE ROLE "+other+" LOGIN")
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, query := range []string{"DROP DATABASE " + db, "DROP ROLE " + login, "DROP ROLE " + other} {
			if _, err := cluster.Exec(cleanup, query); err != nil {
				t.Errorf("clean up CNPG writer fence fixture: %v", err)
			}
		}
	})
	admin := reservationFixturePool(t, socket, "iori_dl01_admin", db)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	reservationFixtureExec(t, cluster, "GRANT iori_runtime TO "+login+", "+other)
	pool := reservationFixturePool(t, socket, login, db)
	foreign := reservationFixturePool(t, socket, other, db)
	first, err := New(pool, reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := New(reservationFixturePool(t, socket, login, db), reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}

	logical := sha256.Sum256([]byte("exact infrastructure protection"))
	uncertain, err := New(pool, readinessFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	if id, from, until, err := uncertain.ConfirmCNPGKindWriterFence(ctx, installation, logical); err == nil ||
		id != "" || !from.IsZero() || !until.IsZero() {
		t.Fatal("returned a signing interval without WAL confirmation")
	}
	var committed string
	if err := admin.QueryRow(ctx, `SELECT interval_id::text FROM iori.cnpg_kind_writer_fences WHERE installation_id = $1`, installation).Scan(&committed); err != nil {
		t.Fatalf("expected an interval whose WAL acknowledgement could be lost: %v", err)
	}

	type result struct {
		id    string
		since time.Time
		until time.Time
		err   error
	}
	results := make(chan result, 2)
	var replicas sync.WaitGroup
	for _, replica := range []*Store{first, second} {
		replicas.Go(func() {
			id, since, until, err := replica.ConfirmCNPGKindWriterFence(ctx, installation, logical)
			results <- result{id, since, until, err}
		})
	}
	replicas.Wait()
	close(results)
	one, two := <-results, <-results
	if one.err != nil || two.err != nil || one.id != committed || one != two || one.until.Sub(one.since) != 2*time.Minute {
		t.Fatalf("inconsistent WAL-confirmed API replicas: %+v %+v", one, two)
	}

	if _, _, _, err := first.ConfirmCNPGKindWriterFence(ctx, installation, sha256.Sum256([]byte("changed VWC"))); !errors.Is(err, ErrCNPGKindWriterFenceConflict) {
		t.Fatalf("changed protection touched the original interval: %v", err)
	}
	foreignReader, err := New(foreign, reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := foreignReader.ConfirmCNPGKindWriterFence(ctx, installation, logical); !errors.Is(err, ErrCNPGKindWriterFenceConflict) {
		t.Fatalf("foreign login could reserve the fence: %v", err)
	}
	for _, sql := range []string{"DELETE FROM iori.cnpg_kind_writer_fences",
		"SELECT snapshot_sha256 FROM iori.cnpg_kind_writer_fences",
		"UPDATE iori.cnpg_kind_writer_fences SET interval_id = gen_random_uuid()"} {
		if _, err := pool.Exec(ctx, sql); !imageImportPrivilegeDenied(err) {
			t.Fatalf("API login directly accessed the fence table: %v", err)
		}
	}

	expired := time.Now().Add(-time.Second)
	if _, err := admin.Exec(ctx, `UPDATE iori.cnpg_kind_writer_fences
		SET active_since = $1::timestamptz, valid_until = $1::timestamptz + '2 minutes'::interval`, expired.Add(-2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	next, starts, until, err := second.ConfirmCNPGKindWriterFence(ctx, installation, logical)
	if err != nil || next == "" || next == committed || starts.Before(expired) || until.Sub(starts) != 2*time.Minute {
		t.Fatalf("exact protection failed to obtain a new interval after expiry: %v", err)
	}
}
