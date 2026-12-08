// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"errors"
	"testing"
	"time"
)

func TestPostgresJobTrustedReservationRequiresExactFreshPolicy(t *testing.T) {
	config, _ := postgresJobLedgerFixture(t)
	wal := new(postgresJobLedgerWAL)
	first := openPostgresJobLedger(t, config, wal)
	second := openPostgresJobLedger(t, config, wal)
	ctx := t.Context()
	gate, ticket := postgresJobTestTicket("trusted")
	if _, err := first.Close(ctx, gate); err != nil {
		t.Fatal(err)
	}
	checkpointPostgresJobGate(t, first, gate)
	permit := postgresJobTestOpeningPermit(gate)
	permit.Admission = PolicyAdmission{Gate: gate, PolicyGeneration: 3, PolicyID: "supply-chain", PolicyRevision: "p2", PolicyDigest: postgresJobTestDigest("b")}
	open, err := first.Open(ctx, gate, permit)
	if err != nil {
		t.Fatal(err)
	}
	admission := permit.Admission
	admission.Gate = open
	admission.ManifestDigest = postgresJobTestDigest("c")
	admission.UsableUntil = time.Now().Add(time.Minute).UTC().Truncate(time.Microsecond)
	for _, test := range []struct {
		name string
		edit func(*PolicyAdmission)
	}{
		{"same generation with base admission", func(a *PolicyAdmission) { *a = PolicyAdmission{Gate: open, PolicyGeneration: a.PolicyGeneration} }},
		{"previous activation of same policy", func(a *PolicyAdmission) { a.PolicyGeneration-- }},
		{"different rules at same revision", func(a *PolicyAdmission) { a.PolicyDigest = postgresJobTestDigest("d") }},
		{"expired proof", func(a *PolicyAdmission) {
			a.UsableUntil = time.Now().Add(-time.Second).UTC().Truncate(time.Microsecond)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			rejected := admission
			test.edit(&rejected)
			if _, dispatch, err := first.Reserve(t.Context(), ticket, rejected); dispatch || !errors.Is(err, ErrStale) {
				t.Fatalf("invalid admission granted dispatch: %t, %v", dispatch, err)
			}
		})
	}
	entry, dispatch, err := first.Reserve(ctx, ticket, admission)
	if err != nil || !dispatch || !entry.HasTrustedAdmission() || entry.HasBaseAdmission() || entry.Admission != admission {
		t.Fatalf("trusted reservation = %+v, %t, %v", entry, dispatch, err)
	}
	read, err := second.ReadSlot(ctx, ticket.Slot)
	if err != nil || read == nil || *read != entry {
		t.Fatalf("read exact trusted slot = %+v, %v", read, err)
	}
	replayed, dispatch, err := second.Reserve(ctx, ticket, PolicyAdmission{})
	if err != nil || dispatch || replayed != entry {
		t.Fatalf("reservation replay = %+v, %t, %v", replayed, dispatch, err)
	}
	const nativeUID = "run-uid"
	if _, err := first.Resolve(ctx, ticket, Physical{UID: nativeUID, Kind: PhysicalRun}); err != nil {
		t.Fatal(err)
	}
	outcome := TerminalOutcome{State: Succeeded, RuntimeImageDigest: ticket.ImageDigest,
		ExecutionEvidenceRef: "execution", OutcomeRef: "outcome", CompletedAt: time.Now().UTC().Add(-time.Second)}
	if _, err := second.RecordOutcome(ctx, open, ticket, nativeUID, outcome); !errors.Is(err, ErrDenied) {
		t.Fatalf("declared image index was accepted in place of its native manifest: %v", err)
	}
	if pending, err := first.Pending(ctx, gate.Scope); err != nil || len(pending) != 1 || pending[0].Ticket != ticket {
		t.Fatalf("unproved terminal runtime image released the trusted run: %+v (%v)", pending, err)
	}
	outcome.RuntimeImageDigest = admission.ManifestDigest
	if _, err := second.RecordOutcome(ctx, open, ticket, nativeUID, outcome); err != nil {
		t.Fatal(err)
	}
	if pending, err := first.Pending(ctx, gate.Scope); err != nil || len(pending) != 0 {
		t.Fatalf("proved terminal runtime image did not release the trusted run: %+v (%v)", pending, err)
	}
}
