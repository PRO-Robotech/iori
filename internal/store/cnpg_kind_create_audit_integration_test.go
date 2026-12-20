// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCNPGKindCreateAuditConfirmsTheExactRecordAcrossReplicas(t *testing.T) {
	f := newCNPGKindStateFixture(t, "iori_cnpg_create_audit_test", "iori_cnpg_create_audit_test_other")
	ctx := t.Context()
	epoch := uuid.NewString()
	record := CNPGKindCreateAuditRecord{Challenge: uuid.NewString(), ExpiresAt: time.Now().Add(8 * time.Second).UTC().Truncate(time.Microsecond),
		Selector: []byte("exact native CREATE selector")}
	proof := record
	proof.Observation = []byte("exact signed original audit event")
	write := func(ledger *Store, epoch string, record CNPGKindCreateAuditRecord, expected error) {
		t.Helper()
		err := ledger.AdvanceCNPGKindCreateAudit(ctx, epoch, record)
		if !errors.Is(err, expected) {
			t.Fatalf("unexpected write result: %v, wanted %v", err, expected)
		}
	}
	assertReservationSQLState(t, f.foreign.AdvanceCNPGKindCreateAudit(ctx, epoch, record), "42501")
	write(f.first, epoch, proof, ErrCNPGKindCreateAuditConflict)
	if err := f.uncertain.AdvanceCNPGKindCreateAudit(ctx, epoch, record); err == nil {
		t.Fatal("the first API reported a request without WAL confirmation")
	}
	write(f.second, epoch, record, nil)
	pending, err := f.first.ReadCNPGKindCreateAudit(ctx, epoch, "")
	if err != nil || len(pending) != 1 || pending[0].Challenge != record.Challenge || !bytes.Equal(pending[0].Selector, record.Selector) ||
		!pending[0].ExpiresAt.Equal(record.ExpiresAt) || pending[0].Observation != nil {
		t.Fatalf("the other API did not recover the exact pending request: %+v %v", pending, err)
	}
	changed := record
	changed.ExpiresAt = record.ExpiresAt.Add(time.Second)
	write(f.second, epoch, changed, ErrCNPGKindCreateAuditConflict)
	changed = proof
	changed.Selector = []byte("another selector")
	write(f.second, epoch, changed, ErrCNPGKindCreateAuditConflict)
	write(f.second, uuid.NewString(), proof, ErrCNPGKindCreateAuditConflict)
	write(f.second, epoch, proof, nil)
	write(f.first, epoch, proof, nil)
	changed = proof
	changed.Observation = []byte("different result")
	write(f.first, epoch, changed, ErrCNPGKindCreateAuditConflict)
	done, err := f.first.ReadCNPGKindCreateAudit(ctx, epoch, record.Challenge)
	if err != nil || len(done) != 1 || !bytes.Equal(done[0].Observation, proof.Observation) {
		t.Fatalf("exact observation was not recovered: %+v %v", done, err)
	}
	if got, err := f.uncertain.ReadCNPGKindCreateAudit(ctx, epoch, record.Challenge); err == nil || len(got) != 0 {
		t.Fatal("an unconfirmed read returned the protected event")
	}
	if got, err := f.foreign.ReadCNPGKindCreateAudit(ctx, epoch, record.Challenge); !hasSQLState(err, "42501") || len(got) != 0 {
		t.Fatal("foreign login read the protected event", err)
	}
	if got, err := f.first.ReadCNPGKindCreateAudit(ctx, epoch, ""); err != nil || len(got) != 0 {
		t.Fatal("signed work remained pending", err)
	}
	if _, err := f.first.pool.Exec(ctx, "DELETE FROM iori.cnpg_kind_create_audit"); !imageImportPrivilegeDenied(err) {
		t.Fatal("API login directly edited the audit table", err)
	}

	assertReservationSQLState(t, Rollback(ctx, f.admin), "0A000")
	reservationFixtureExec(t, f.admin, `UPDATE iori.cnpg_kind_create_audit
		SET expires_at = clock_timestamp() - interval '1 second', requested_at = clock_timestamp() - interval '5 seconds'`)
	if got, err := f.first.ReadCNPGKindCreateAudit(ctx, epoch, record.Challenge); err != nil || len(got) != 0 {
		t.Fatal("expired observation stayed readable", err)
	}
	var expiry time.Time
	if err := f.admin.QueryRow(ctx, "SELECT expires_at FROM iori.cnpg_kind_create_audit").Scan(&expiry); err != nil {
		t.Fatal(err)
	}
	record.ExpiresAt = expiry
	write(f.second, epoch, record, ErrCNPGKindCreateAuditConflict)
	next := CNPGKindCreateAuditRecord{Challenge: uuid.NewString(), ExpiresAt: time.Now().Add(8 * time.Second).Truncate(time.Microsecond), Selector: record.Selector}
	write(f.second, epoch, next, nil)
	var retained int
	if err := f.admin.QueryRow(ctx, "SELECT count(*) FROM iori.cnpg_kind_create_audit").Scan(&retained); err != nil || retained != 1 {
		t.Fatal("old observations were not retired", err)
	}
}
