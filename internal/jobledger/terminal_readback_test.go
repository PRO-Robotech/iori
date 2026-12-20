// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"
	"testing"
)

func TestOwnerWithTerminalReadbackNeverRecordsAnUnconfirmedOutcome(t *testing.T) {
	for _, check := range []struct {
		name      string
		change    func(*terminalFixture)
		wantReads int
		wantPlans int
		planErr   error
		want      error
	}{
		{name: "active Job", change: func(f *terminalFixture) { f.observation.Conditions = nil },
			wantReads: 1, want: ErrOutcomePending},
		{name: "only a sealed plan and a terminal condition", wantReads: 1, wantPlans: 1, want: ErrUnavailable},
		{name: "historical plan changed", wantReads: 1, wantPlans: 1, planErr: ErrDenied, want: ErrDenied},
		{name: "already verified WAL result", change: func(f *terminalFixture) {
			f.record = &OutcomeRecord{Ticket: f.entry.Ticket, JobUID: f.entry.Object.UID, Outcome: f.outcome}
		}},
	} {
		t.Run(check.name, func(t *testing.T) {
			owner, journal, _, gate, key := newJobFixture(t)
			entry, err := owner.Start(t.Context(), gate, key, fixtureDefinition)
			if err != nil {
				t.Fatal(err)
			}
			fixture := newTerminalFixture(journal, entry)
			owner.journal = fixture
			if check.change != nil {
				check.change(fixture)
			}
			plans := 0
			owner, err = owner.WithTerminalReadback(fixture, func(_ context.Context, ticket Ticket) error {
				plans++
				if ticket != entry.Ticket {
					t.Fatal("readback requested a new plan instead of the original ticket")
				}
				return check.planErr
			})
			if err != nil {
				t.Fatal(err)
			}
			outcome, err := owner.Settle(t.Context(), gate, key)
			if !errors.Is(err, check.want) || fixture.reads != check.wantReads || plans != check.wantPlans || fixture.writes != 0 {
				t.Fatalf("settle=%v, job reads=%d, historical plan reads=%d, writes=%d", err, fixture.reads, plans, fixture.writes)
			}
			if err == nil && (outcome.Ticket != entry.Ticket || outcome.JobUID != entry.Object.UID ||
				outcome.Outcome.ExecutionEvidenceRef != fixture.outcome.ExecutionEvidenceRef) {
				t.Fatal("readback changed the previously accepted outcome")
			}
		})
	}
}
