// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestOwnerSettlesExactTerminalJobAndRecoversItsRecord(t *testing.T) {
	owner, journal, backend, gate, key := newJobFixture(t)
	entry, err := owner.Start(t.Context(), gate, key, fixtureDefinition)
	if err != nil {
		t.Fatal(err)
	}
	fixture := newTerminalFixture(journal, entry)
	owner.journal = fixture
	owner, err = owner.WithTerminal(fixture, fixture)
	if err != nil {
		t.Fatal(err)
	}
	first, err := owner.Settle(t.Context(), gate, key)
	if err != nil || first.Ticket != entry.Ticket || first.JobUID != entry.Object.UID ||
		first.Outcome.ExecutionEvidenceRef != fixture.outcome.ExecutionEvidenceRef {
		t.Fatalf("settlement = %+v, %v", first, err)
	}
	next := successor(gate)
	if _, err := owner.Close(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Settle(t.Context(), gate, key); !errors.Is(err, ErrStale) {
		t.Fatalf("superseded gate could read an outcome: %v", err)
	}
	replayed, err := owner.Settle(t.Context(), next, key)
	if err != nil || replayed.JobUID != first.JobUID || replayed.Outcome.ExecutionEvidenceRef != first.Outcome.ExecutionEvidenceRef ||
		fixture.reads != 2 || fixture.proofs != 1 || fixture.writes != 1 || backend.starts.Load() != 1 {
		t.Fatalf("replay = %+v, %v; reads %d proofs %d writes %d starts %d", replayed, err,
			fixture.reads, fixture.proofs, fixture.writes, backend.starts.Load())
	}
}

func TestOwnerKeepsUnprovenTerminalEffectsPending(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*terminalFixture, *fixtureBackend)
		want   error
	}{
		{"native pending", func(f *terminalFixture, _ *fixtureBackend) { f.observation.Conditions = nil }, ErrOutcomePending},
		{"terminal condition with terminating Pod", func(f *terminalFixture, _ *fixtureBackend) {
			f.observation.Terminating = 1
		}, ErrOutcomePending},
		{"terminal condition with uncounted Pod", func(f *terminalFixture, _ *fixtureBackend) {
			f.observation.UncountedPods = 1
		}, ErrOutcomePending},
		{"different native UID", func(f *terminalFixture, _ *fixtureBackend) { f.observation.UID = "another-job" }, ErrUnavailable},
		{"different completion time", func(f *terminalFixture, _ *fixtureBackend) {
			f.outcome.CompletedAt = f.outcome.CompletedAt.Add(time.Second)
		}, ErrDenied},
		{"undrained runtime", func(f *terminalFixture, _ *fixtureBackend) { f.proofErr = ErrUnavailable }, ErrUnavailable},
		{"claimed fence still unproven", func(f *terminalFixture, _ *fixtureBackend) { f.entry.FenceClaimed = true }, ErrDenied},
		{"retained name changed", func(_ *terminalFixture, b *fixtureBackend) { b.object.UID = "replacement" }, ErrUnavailable},
		{"native resource version changed during verification", func(f *terminalFixture, _ *fixtureBackend) {
			f.beforeProof = func() { f.observation.ResourceVersion = "24" }
		}, ErrUnavailable},
		{"native UID changed during verification", func(f *terminalFixture, _ *fixtureBackend) {
			f.beforeProof = func() { f.observation.UID = "replacement" }
		}, ErrUnavailable},
		{"gate superseded during verification", func(f *terminalFixture, _ *fixtureBackend) {
			f.beforeProof = func() { f.gate = successor(f.gate) }
		}, ErrStale},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner, journal, backend, gate, key := newJobFixture(t)
			entry, err := owner.Start(t.Context(), gate, key, fixtureDefinition)
			if err != nil {
				t.Fatal(err)
			}
			fixture := newTerminalFixture(journal, entry)
			owner.journal = fixture
			owner, err = owner.WithTerminal(fixture, fixture)
			if err != nil {
				t.Fatal(err)
			}
			tc.change(fixture, backend)
			if record, err := owner.Settle(t.Context(), gate, key); !errors.Is(err, tc.want) || record.JobUID != "" || fixture.writes != 0 {
				t.Fatalf("outcome = %+v, %v; writes %d", record, err, fixture.writes)
			}
		})
	}
}

func TestNativeJobFailureUsesItsTerminalConditionTime(t *testing.T) {
	unsuspended := false
	completed := time.Now().Add(-time.Minute).UTC()
	job := kubeobserve.JobObservation{Suspend: &unsuspended, ResourceVersion: "23", Failed: 1,
		Conditions: []kubeobserve.JobCondition{{Type: "Failed", Status: "True", LastTransitionTime: &completed}}}
	state, observed, err := NativeOutcome(job)
	if err != nil || state != Failed || !observed.Equal(completed) {
		t.Fatalf("failure = %s, %v, %v", state, observed, err)
	}
	job.Conditions = append(job.Conditions, kubeobserve.JobCondition{Type: "Complete", Status: "True"})
	if _, _, err := NativeOutcome(job); !errors.Is(err, ErrDenied) {
		t.Fatalf("contradictory terminal conditions = %v", err)
	}
}

func TestPostgresJobTerminalOwnerHandoffAndReplay(t *testing.T) {
	config, _ := postgresJobLedgerFixture(t)
	wal := new(postgresJobLedgerWAL)
	first := openPostgresJobLedger(t, config, wal)
	second := openPostgresJobLedger(t, config, wal)
	gate, testTicket := postgresJobTestTicket("terminal-handoff")
	backend := new(fixtureBackend)
	old, err := NewOwner(gate.Scope, first, backend, fixtureAuthority{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	openPostgresJobGate(t, first, gate)
	started, err := old.Start(ctx, Gate{Scope: gate.Scope, Pair: gate.Pair, ControllerID: gate.ControllerID, Open: true}, testTicket.Key, testTicket.DefinitionDigest)
	if err != nil {
		t.Fatal(err)
	}
	evidence := newTerminalFixture(&fixtureJournal{entry: &started}, started)
	successor, err := NewOwner(gate.Scope, second, backend, fixtureAuthority{})
	if err != nil {
		t.Fatal(err)
	}
	successor, err = successor.WithTerminal(evidence, evidence)
	if err != nil {
		t.Fatal(err)
	}
	next := nextPostgresJobGate(gate)
	if _, err := successor.Close(ctx, next); err != nil {
		t.Fatal(err)
	}
	if _, err := successor.MeasureClosed(ctx, next); !errors.Is(err, ErrDenied) {
		t.Fatalf("unverified workload did not hold handoff: %v", err)
	}
	record, err := successor.Settle(ctx, next, testTicket.Key)
	if err != nil || record.Ticket != started.Ticket || record.JobUID != started.Object.UID {
		t.Fatalf("closed successor did not record its predecessor: %+v, %v", record, err)
	}
	if _, err := successor.MeasureClosed(ctx, next); err != nil {
		t.Fatal(err)
	}
	open, err := successor.Open(ctx, next, BarrierSubmission{})
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := successor.Start(ctx, open, testTicket.Key, testTicket.DefinitionDigest)
	if err != nil || replayed.Ticket != started.Ticket || backend.starts.Load() != 1 {
		t.Fatalf("rollback repeated a native run: %+v, %v; starts %d", replayed, err, backend.starts.Load())
	}
	read, err := successor.Settle(ctx, open, testTicket.Key)
	if err != nil || read.Ticket != record.Ticket || !read.Outcome.equal(record.Outcome) || evidence.proofs != 1 {
		t.Fatalf("previous outcome changed on rollback: %+v, %v", read, err)
	}
}

type terminalFixture struct {
	*fixtureJournal
	observation           kubeobserve.JobObservation
	outcome               TerminalOutcome
	record                *OutcomeRecord
	proofErr              error
	beforeProof           func()
	reads, proofs, writes int
}

func newTerminalFixture(journal *fixtureJournal, entry Entry) *terminalFixture {
	completed := time.Now().Add(-time.Minute).UTC()
	unsuspended := false
	return &terminalFixture{fixtureJournal: journal,
		observation: kubeobserve.JobObservation{Name: entry.Ticket.Slot.Name, Namespace: entry.Ticket.Slot.Namespace,
			NamespaceUID: kubeobserve.UID(entry.Ticket.Slot.NamespaceUID), UID: kubeobserve.UID(entry.Object.UID),
			ResourceVersion: "23", Suspend: &unsuspended, Succeeded: 1, CompletionTime: &completed,
			Conditions: []kubeobserve.JobCondition{{Type: "Complete", Status: "True"}}},
		outcome: TerminalOutcome{State: Succeeded, RuntimeImageDigest: fixtureDefinition, ExecutionEvidenceRef: "job-evidence",
			OutcomeRef: "runtime-proof", CompletedAt: completed, Bindings: []OutcomeBinding{}},
	}
}

func (f *terminalFixture) Get(_ context.Context, query kubeobserve.JobQuery) (kubeobserve.JobObservation, error) {
	f.reads++
	if query.CommandMarker != f.entry.Ticket.RunMarker || query.Name != f.entry.Ticket.Slot.Name ||
		string(query.UID) != f.entry.Object.UID {
		return kubeobserve.JobObservation{}, ErrInvalid
	}
	return f.observation, nil
}

func (f *terminalFixture) ConfirmOutcome(_ context.Context, ticket Ticket, object Physical, claimed bool, observation kubeobserve.JobObservation) (TerminalOutcome, error) {
	f.proofs++
	if ticket != f.entry.Ticket || object != f.entry.Object || claimed != f.entry.FenceClaimed ||
		observation.ResourceVersion != f.observation.ResourceVersion {
		return TerminalOutcome{}, ErrInvalid
	}
	if f.beforeProof != nil {
		f.beforeProof()
	}
	return f.outcome, f.proofErr
}

func (f *terminalFixture) ReadOutcome(context.Context, Key) (*OutcomeRecord, error) {
	return f.record, nil
}

func (f *terminalFixture) RecordOutcome(_ context.Context, gate Gate, ticket Ticket, uid string, outcome TerminalOutcome) (OutcomeRecord, error) {
	f.writes++
	if gate != f.gate || ticket != f.entry.Ticket || uid != f.entry.Object.UID {
		return OutcomeRecord{}, ErrStale
	}
	f.record = &OutcomeRecord{Ticket: ticket, JobUID: uid, Outcome: outcome}
	return *f.record, nil
}
