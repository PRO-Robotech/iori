// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestObserveActiveRunRecoversNativeUIDBeforeStartConfirmsIt(t *testing.T) {
	owner, ledger, backend, gate, key := newJobFixture(t)
	ctx := t.Context()
	plan, admission, err := owner.authority.Plan(ctx, gate, key, fixtureDefinition)
	if err != nil {
		t.Fatal(err)
	}
	ticket, template, err := renderTicket(gate, key, fixtureDefinition, plan)
	if err != nil {
		t.Fatal(err)
	}
	if _, dispatch, err := ledger.Reserve(ctx, ticket, admission); err != nil || !dispatch {
		t.Fatalf("reserve = %t, %v", dispatch, err)
	}
	query := activeRunQueryFor(ticket, gate, "original-uid")
	if err := owner.ObserveActiveRun(ctx, query); !errors.Is(err, ErrDenied) {
		t.Fatalf("empty native slot got %v", err)
	}
	if err := backend.Create(ctx, ticket, template); err != nil {
		t.Fatal(err)
	}
	wrongUID := query
	wrongUID.JobUID = "different-uid"
	if err := owner.ObserveActiveRun(ctx, wrongUID); !errors.Is(err, ErrDenied) {
		t.Fatalf("foreign Job UID got %v", err)
	}
	if actual, err := ledger.Read(ctx, key); err != nil || actual == nil || actual.State != Reserved {
		t.Fatalf("unexpected source row after rejected observation: %+v, %v", actual, err)
	}
	if err := owner.ObserveActiveRun(ctx, query); err != nil {
		t.Fatalf("observe native Job while reserved: %v", err)
	}
	actual, err := owner.Start(ctx, gate, key, fixtureDefinition)
	if err != nil || actual.State != Created || actual.Object != (Physical{Kind: PhysicalRun, UID: query.JobUID}) || backend.starts.Load() != 1 {
		t.Fatalf("start did not recover same Job: %+v, %v, creates %d", actual, err, backend.starts.Load())
	}
}

func TestObserveActiveRunRejectsMismatchedEvidenceAndChangedGate(t *testing.T) {
	owner, ledger, backend, gate, key := newJobFixture(t)
	ctx := t.Context()
	entry, err := owner.Start(ctx, gate, key, fixtureDefinition)
	if err != nil {
		t.Fatal(err)
	}
	query := activeRunQueryFor(entry.Ticket, gate, entry.Object.UID)
	if err := owner.ObserveActiveRun(ctx, query); err != nil {
		t.Fatalf("observe confirmed Job: %v", err)
	}
	otherDigest := "sha256:" + strings.Repeat("2", 64)
	for _, test := range []struct {
		name   string
		change func(*ActiveRunQuery)
	}{
		{name: "render digest", change: func(q *ActiveRunQuery) { q.ChangeDigest = otherDigest }},
		{name: "definition digest", change: func(q *ActiveRunQuery) { q.DefinitionDigest = otherDigest }},
		{name: "foreign cluster", change: func(q *ActiveRunQuery) { q.Slot.ClusterID = "other" }},
		{name: "recreated namespace", change: func(q *ActiveRunQuery) { q.Slot.NamespaceUID = "recreated" }},
		{name: "another runKey", change: func(q *ActiveRunQuery) {
			q.Key.RunKey = "R2"
			q.Slot.Name = JobName(q.Key)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			wrong := query
			test.change(&wrong)
			if err := owner.ObserveActiveRun(t.Context(), wrong); !errors.Is(err, ErrDenied) {
				t.Fatalf("mismatched query got %v", err)
			}
		})
	}
	backend.object = Physical{Kind: PhysicalFence, UID: query.JobUID}
	if err := owner.ObserveActiveRun(ctx, query); !errors.Is(err, ErrDenied) {
		t.Fatalf("sentinel got %v", err)
	}
	backend.object = entry.Object
	owner.backend = &advanceDuringJobRead{Backend: backend, journal: ledger, next: successor(gate)}
	if err := owner.ObserveActiveRun(ctx, query); !errors.Is(err, ErrStale) {
		t.Fatalf("gate closed after native read got %v", err)
	}
}

func activeRunQueryFor(ticket Ticket, gate Gate, uid string) ActiveRunQuery {
	return ActiveRunQuery{Gate: gate, Key: ticket.Key, DefinitionDigest: ticket.DefinitionDigest,
		ChangeDigest: ticket.ChangeDigest, Slot: ticket.Slot, JobUID: uid}
}

type advanceDuringJobRead struct {
	Backend
	journal Journal
	next    Gate
}

func (b *advanceDuringJobRead) Read(ctx context.Context, ticket Ticket) (Physical, error) {
	observed, err := b.Backend.Read(ctx, ticket)
	if err != nil {
		return Physical{}, err
	}
	if _, err := b.journal.Close(ctx, b.next); err != nil {
		return Physical{}, err
	}
	return observed, nil
}
