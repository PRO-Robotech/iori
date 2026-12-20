// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/store"
)

func checkMigrationJobObservationFixture(t *testing.T, base *pgxpool.Config, wal *migrationFixtureWAL, writer *CNPGMigrationLeasePostgres,
	req CNPGMigrationLeaseRequest,
) {
	t.Helper()
	ctx := t.Context()
	db := &req.Key.Database
	db.Order.Key.Scope.InstallationID, req.Job.InstallationID = "iori-mvp", "iori-mvp"
	db.Namespace.Scope = db.Order.Key.Scope
	a := db.Namespace.Scope.Address
	db.SourceID = databaseidentity.SourceID("iori-mvp", a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, db.Order.Key.RequestID)
	req.Key.Login = cnpgMigrationLogin(req.Job, db.Resources)
	lease, err := writer.Reserve(ctx, req)
	if err != nil || lease.Phase != CNPGMigrationReserved {
		t.Fatal("could not reserve the exact Job for the observation", err)
	}
	open := func(user string) *pgxpool.Pool {
		t.Helper()
		cfg := base.Copy()
		cfg.ConnConfig.User = user
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	api, neighbor := open("iori_api"), open("iori_job_migration_neighbor")
	journal, err := store.NewMigrationJobObservationStore(ctx, api, wal)
	if err != nil {
		t.Fatal("the PostgreSQL observation contract was not installed", err)
	}
	if _, err := store.NewMigrationJobObservationStore(ctx, neighbor, wal); !errors.Is(err, store.ErrWALUnavailable) {
		t.Fatal("neighbor login was admitted", err)
	}
	for _, attempt := range []struct {
		pool *pgxpool.Pool
		sql  string
	}{
		{api, `SELECT nonce FROM iori_job_migration_observation.requests WHERE false`},
		{neighbor, `SELECT nonce FROM iori_job_migration_observation.read('iori-mvp', NULL::uuid, 1)`},
	} {
		var pgErr *pgconn.PgError
		var nonce string
		err := attempt.pool.QueryRow(ctx, attempt.sql).Scan(&nonce)
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatal("unexpected privilege on the migration Job witness", err)
		}
	}

	nonce, worker := uuid.NewString(), uuid.NewString()
	now := time.Now().UTC().Truncate(time.Microsecond)
	deadline := now.Add(2 * time.Second)
	packet := func(lease CNPGMigrationLeaseRecord, nonce string, deadline time.Time) []byte {
		t.Helper()
		out, err := json.Marshal(map[string]any{"nonce": nonce, "startedAt": now, "deadline": deadline, "lease": lease})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	submission := store.MigrationJobObservationRecord{Nonce: nonce, RequestedAt: now, Deadline: deadline,
		Request: packet(lease, nonce, deadline)}
	for range 2 {
		if err := journal.Submit(ctx, submission); err != nil {
			t.Fatal("exact replay of an open lease was refused", err)
		}
	}
	other := lease
	other.Request.Key.PodUID = uuid.NewString()
	changed := submission
	changed.Request = packet(other, nonce, deadline)
	if err := journal.Submit(ctx, changed); !errors.Is(err, store.ErrMigrationJobObservationConflict) {
		t.Fatal("SQL accepted a different Pod of the same decision", err)
	}

	claim, err := journal.Claim(ctx, worker)
	if err != nil || claim == nil || claim.Worker != worker || claim.Nonce != nonce ||
		claim.ClaimedAt.IsZero() || !bytes.Equal(claim.Request, submission.Request) {
		t.Fatal("claim lost the exact scope", err)
	}
	restarted, err := store.NewMigrationJobObservationStore(ctx, api, wal)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := restarted.Claim(ctx, uuid.NewString()); err != nil || other != nil {
		t.Fatal("a new worker stole a live claim", err)
	}
	retry, err := restarted.Claim(ctx, worker)
	if err != nil || retry == nil || !retry.ClaimedAt.Equal(claim.ClaimedAt) {
		t.Fatal("claim was lost when reopening the store", err)
	}
	ackedAt := time.Now().UTC().Truncate(time.Microsecond)
	raw, err := json.Marshal(map[string]any{"nonce": nonce, "worker": worker,
		"observedAt": ackedAt, "validUntil": deadline, "denied": true})
	if err != nil {
		t.Fatal(err)
	}
	claim.Result, claim.ValidUntil = raw, deadline
	stolen := *claim
	stolen.Worker = uuid.NewString()
	if err := restarted.Complete(ctx, stolen); !errors.Is(err, store.ErrMigrationJobObservationConflict) {
		t.Fatal("a second worker completed a claim", err)
	}
	for range 2 {
		if err := restarted.Complete(ctx, *claim); err != nil {
			t.Fatal("could not confirm an exact worker result", err)
		}
	}
	wal.reject.Store(true)
	if got, err := restarted.Read(ctx, nonce); got != nil || err == nil {
		t.Fatal("observation escaped a failed WAL confirmation", err)
	}
	wal.reject.Store(false)
	if got, err := restarted.Read(ctx, nonce); err != nil || got == nil || !bytes.Equal(got.Result, raw) {
		t.Fatal("could not read the original WAL-confirmed result", err)
	}
	if issued, err := writer.ConfirmIssued(ctx, lease, 991); err != nil || issued.Phase != CNPGMigrationIssued {
		t.Fatal("could not move the lease to its next version", err)
	}
	if got, err := restarted.Read(ctx, nonce); err != nil || got != nil {
		t.Fatal("the original lease version's result survived a phase transition", err)
	}
	closing, err := writer.BeginRevoke(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restarted.Read(ctx, nonce); err != nil || got != nil {
		t.Fatal("revoked lease returned its completed proof", err)
	}
	if err := restarted.Complete(ctx, *claim); !errors.Is(err, store.ErrMigrationJobObservationConflict) {
		t.Fatal("revoked lease accepted replay of its completed proof", err)
	}
	if err := writer.FinishRevoke(ctx, closing); err != nil {
		t.Fatal(err)
	}
}
