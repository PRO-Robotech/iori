// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestCNPGKindQualificationRecordsOnlyOneClaimThroughWAL(t *testing.T) {
	f := newCNPGKindStateFixture(t, "iori_cnpg_qualification_capture_test", "iori_cnpg_qualification_test_other")
	ctx := t.Context()
	epoch := uuid.NewString()
	request := CNPGKindQualificationCaptureRecord{Nonce: uuid.NewString(), ExpiresAt: time.Now().Add(8 * time.Second).UTC().Truncate(time.Microsecond),
		Request: []byte("exact qualification coordinates and digests")}
	mutate := func(s *Store, record CNPGKindQualificationCaptureRecord, expected error) {
		t.Helper()
		err := s.AdvanceCNPGKindQualificationCapture(ctx, epoch, record)
		if !errors.Is(err, expected) {
			t.Fatalf("qualification write: %v, wanted %v", err, expected)
		}
	}
	hasSQLState := func(err error, code string) bool {
		var pgErr *pgconn.PgError
		return errors.As(err, &pgErr) && pgErr.Code == code
	}
	if err := f.foreign.AdvanceCNPGKindQualificationCapture(ctx, epoch, request); !hasSQLState(err, "42501") {
		t.Fatal("foreign login has function execution privileges", err)
	}
	if rows, err := f.foreign.ReadCNPGKindQualificationCapture(ctx, epoch, request.Nonce); !hasSQLState(err, "42501") || len(rows) != 0 {
		t.Fatal("foreign login has read function execution privileges", err)
	}
	mutate(f.first, request, nil)
	claimed := request
	claimed.Claim = uuid.NewString()
	if err := f.uncertain.AdvanceCNPGKindQualificationCapture(ctx, epoch, claimed); err == nil {
		t.Fatal("claim with failed WAL confirmation authorized a probe")
	}
	mutate(f.second, claimed, nil)
	loser := claimed
	loser.Claim = uuid.NewString()
	mutate(f.first, loser, ErrCNPGKindQualificationConflict)
	if rows, err := f.second.ReadCNPGKindQualificationCapture(ctx, epoch, ""); err != nil || len(rows) != 0 {
		t.Fatal("claimed work was offered to a second capture", err)
	}
	sealed := claimed
	sealed.Capture = []byte("signed native qualification proof")
	mutate(f.second, sealed, nil)
	mutate(f.first, sealed, nil)
	changed := sealed
	changed.Capture = []byte("another proof")
	mutate(f.first, changed, ErrCNPGKindQualificationConflict)
	changed = sealed
	changed.ExpiresAt = changed.ExpiresAt.Add(time.Second)
	mutate(f.first, changed, ErrCNPGKindQualificationConflict)
	rows, err := f.first.ReadCNPGKindQualificationCapture(ctx, epoch, request.Nonce)
	if err != nil || len(rows) != 1 || !bytes.Equal(rows[0].Capture, sealed.Capture) || !bytes.Equal(rows[0].Request, sealed.Request) ||
		!rows[0].ExpiresAt.Equal(request.ExpiresAt) {
		t.Fatalf("exact qualified response was not recovered: %+v %v", rows, err)
	}
	if rows, err := f.uncertain.ReadCNPGKindQualificationCapture(ctx, epoch, request.Nonce); err == nil || len(rows) != 0 {
		t.Fatal("unconfirmed read returned a proof")
	}
	if _, err := f.first.pool.Exec(ctx, "DELETE FROM iori.cnpg_kind_qualification_captures"); !hasSQLState(err, "42501") {
		t.Fatal("API login can write the qualification table directly", err)
	}

	lock, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback(ctx)
	if _, err := lock.Exec(ctx, "LOCK TABLE iori.cnpg_kind_qualification_captures IN ACCESS SHARE MODE"); err != nil {
		t.Fatal(err)
	}
	if err := Rollback(ctx, f.admin); !hasSQLState(err, "55P03") {
		t.Fatal("qualification rollback did not fail immediately for a locked table", err)
	}
	if err := lock.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := Rollback(ctx, f.admin); err == nil || !strings.Contains(err.Error(), "qualification capture has a live request") {
		t.Fatal("rollback removed a live qualification capture", err)
	}
	reservationFixtureExec(t, f.admin, `UPDATE iori.cnpg_kind_qualification_captures
		SET requested_at = clock_timestamp() - interval '5 seconds', expires_at = clock_timestamp() - interval '1 second'`)
	if rows, err := f.second.ReadCNPGKindQualificationCapture(ctx, epoch, request.Nonce); err != nil || len(rows) != 0 {
		t.Fatal("expired qualification evidence remained available", err)
	}
	if err := Rollback(ctx, f.admin); err != nil {
		t.Fatal("could not remove expired qualification evidence", err)
	}
}
