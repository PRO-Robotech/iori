// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestJobOwnerReadOpenMatchesWALActivation(t *testing.T) {
	owner, journal, backend, open, key := newJobFixture(t)
	closed := open
	closed.Open = false
	activation := "sha256:" + strings.Repeat("a", 64)
	journal.activation = activation
	owner.authority = jobOpenActivationFixture{activation: activation}
	if accepted, err := owner.ReadOpen(t.Context(), closed); err != nil || accepted != open {
		t.Fatalf("exact opening = %+v, %v", accepted, err)
	}
	owner.authority = jobOpenActivationFixture{activation: "sha256:" + strings.Repeat("b", 64)}
	if _, err := owner.ReadOpen(t.Context(), closed); !errors.Is(err, ErrStale) {
		t.Fatalf("different accepted digest returned an opening: %v", err)
	}
	plan, _, err := (fixtureAuthority{}).Plan(t.Context(), open, key, fixtureDefinition)
	if err != nil {
		t.Fatal(err)
	}
	ticket, _, err := renderTicket(open, key, fixtureDefinition, plan)
	if err != nil {
		t.Fatal(err)
	}
	settled := Entry{Ticket: ticket, State: Created, Object: Physical{UID: "previous-job", Kind: PhysicalRun}}
	journal.entry = &settled
	if entry, err := owner.Start(t.Context(), open, key, fixtureDefinition); err != nil || entry != settled || backend.starts.Load() != 0 {
		t.Fatalf("historical run was not read back: %+v, %v", entry, err)
	}
}

type jobOpenActivationFixture struct {
	fixtureAuthority
	activation string
}

func (a jobOpenActivationFixture) ReadOpenActivation(context.Context, Gate) (string, error) {
	return a.activation, nil
}

func TestOwnerSealsNameBeforeDelayedJobCreate(t *testing.T) {
	owner, _, backend, gate, key := newJobFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	entered, release := make(chan struct{}), make(chan struct{})
	backend.beforeCreate = func(ctx context.Context) error {
		close(entered)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	result := make(chan error, 1)
	go func() {
		_, err := owner.Start(ctx, gate, key, fixtureDefinition)
		result <- err
	}()
	select {
	case <-entered:
	case err := <-result:
		t.Fatalf("Job did not reach dispatch: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	next := successor(gate)
	if _, err := owner.Close(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	entry, err := owner.Seal(t.Context(), next, key)
	if err != nil || entry.State != Fenced || entry.Object != (Physical{UID: "sentinel-uid", Kind: PhysicalFence}) {
		t.Fatalf("expected retained sentinel: %+v, %v", entry, err)
	}
	opened, err := owner.Open(t.Context(), next, BarrierSubmission{})
	if err != nil || !opened.Open {
		t.Fatalf("confirmed sentinel did not clear the barrier: %+v, %v", opened, err)
	}
	close(release)
	if err := <-result; !errors.Is(err, ErrStale) {
		t.Fatalf("old caller did not lose its gate: %v", err)
	}
	replay, err := owner.Start(t.Context(), opened, key, fixtureDefinition)
	if err != nil || replay != entry || backend.starts.Load() != 1 || backend.fences.Load() != 1 {
		t.Fatalf("one confirmed sentinel expected: %+v, err %v, calls %d/%d", replay, err, backend.starts.Load(), backend.fences.Load())
	}
}

func TestOwnerRecoversRealJobAfterLostResponse(t *testing.T) {
	owner, _, backend, gate, key := newJobFixture(t)
	backend.loseStartResponse = true
	entry, err := owner.Start(t.Context(), gate, key, fixtureDefinition)
	if err != nil || entry.State != Created || entry.Object != (Physical{UID: "original-uid", Kind: PhysicalRun}) {
		t.Fatalf("lost response must recover the original UID: %+v, %v", entry, err)
	}
	replay, err := owner.Start(t.Context(), gate, key, fixtureDefinition)
	if err != nil || replay != entry || backend.starts.Load() != 1 {
		t.Fatalf("logical run replay dispatched again: %+v, %v", replay, err)
	}
	if _, err := owner.Start(t.Context(), gate, key, "sha256:"+strings.Repeat("2", 64)); !errors.Is(err, ErrConflict) {
		t.Fatalf("another definition under the same key must conflict: %v", err)
	}
	next := successor(gate)
	if _, err := owner.Close(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	result, err := owner.Seal(t.Context(), next, key)
	if err != nil || result != entry || backend.fences.Load() != 0 {
		t.Fatalf("closing changed the original winner: %+v, %v", result, err)
	}
	if _, err := owner.Open(t.Context(), next, BarrierSubmission{}); !errors.Is(err, ErrStale) {
		t.Fatalf("unresolved real Job must hold the barrier: %v", err)
	}
}

func TestOwnerDoesNotRepeatUncertainJobOrFencePermission(t *testing.T) {
	owner, ledger, backend, gate, key := newJobFixture(t)
	ledger.loseReservation = true
	if _, err := owner.Start(t.Context(), gate, key, fixtureDefinition); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("withheld WAL proof must fail closed: %v", err)
	}
	if _, err := owner.Start(t.Context(), gate, key, fixtureDefinition); !errors.Is(err, ErrSlotEmpty) {
		t.Fatalf("repeat should observe the empty physical slot: %v", err)
	}
	next := successor(gate)
	if _, err := owner.Close(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	ledger.loseFenceClaim = true
	if _, err := owner.Seal(t.Context(), next, key); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("fence WAL proof must fail closed: %v", err)
	}
	if _, err := owner.Seal(t.Context(), next, key); !errors.Is(err, ErrSlotEmpty) {
		t.Fatalf("repeat must keep awaiting the known name: %v", err)
	}
	if backend.starts.Load() != 0 || backend.fences.Load() != 0 {
		t.Fatal("a missing durable confirmation dispatched a Kubernetes request")
	}
}

func TestOwnerRejectsInvalidTemplateBeforeReservation(t *testing.T) {
	owner, ledger, backend, gate, key := newJobFixture(t)
	backend.invalidTemplate = true
	if _, err := owner.Start(t.Context(), gate, key, fixtureDefinition); !errors.Is(err, ErrDenied) || ledger.entry != nil {
		t.Fatalf("invalid template spent the permit: entry %+v, error %v", ledger.entry, err)
	}
	backend.invalidTemplate = false
	if entry, err := owner.Start(t.Context(), gate, key, fixtureDefinition); err != nil || entry.State != Created || backend.starts.Load() != 1 {
		t.Fatalf("corrected template was not dispatched once: %+v, error %v", entry, err)
	}
}

func TestOwnerKeepsFencePermitWhenAuthorityIsUnavailable(t *testing.T) {
	owner, ledger, backend, gate, key := newJobFixture(t)
	ledger.loseReservation = true
	if _, err := owner.Start(t.Context(), gate, key, fixtureDefinition); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	next := successor(gate)
	if _, err := owner.Close(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	owner.authority = &failingSealAuthority{}
	if _, err := owner.Seal(t.Context(), next, key); !errors.Is(err, ErrUnavailable) || ledger.entry.FenceClaimed {
		t.Fatalf("temporary failure spent the fence permit: entry %+v, error %v", ledger.entry, err)
	}
	if entry, err := owner.Seal(t.Context(), next, key); err != nil || entry.State != Fenced || backend.fences.Load() != 1 {
		t.Fatalf("restored authority did not permit exactly one fence: %+v, error %v", entry, err)
	}
}

func TestOwnerKeepsFencePermitWhenPreparationFails(t *testing.T) {
	owner, ledger, backend, gate, key := newJobFixture(t)
	ledger.loseReservation = true
	if _, err := owner.Start(t.Context(), gate, key, fixtureDefinition); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	next := successor(gate)
	if _, err := owner.Close(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	backend.prepareFenceErr = ErrUnavailable
	if _, err := owner.Seal(t.Context(), next, key); !errors.Is(err, ErrUnavailable) || ledger.entry.FenceClaimed || backend.fences.Load() != 0 {
		t.Fatalf("failed preparation spent the permit: entry %+v, error %v", ledger.entry, err)
	}
	backend.prepareFenceErr = nil
	if entry, err := owner.Seal(t.Context(), next, key); err != nil || entry.State != Fenced || backend.fences.Load() != 1 {
		t.Fatalf("recovered preparation did not send once: %+v, %v", entry, err)
	}
}

func TestOwnerRechecksGateBeforeReturningSealResult(t *testing.T) {
	owner, ledger, backend, gate, key := newJobFixture(t)
	ledger.loseReservation = true
	if _, err := owner.Start(t.Context(), gate, key, fixtureDefinition); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	next := successor(gate)
	if _, err := owner.Close(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	newer := successor(next)
	backend.beforeFence = func(ctx context.Context) {
		if _, err := owner.Close(ctx, newer); err != nil {
			t.Fatal(err)
		}
	}
	if entry, err := owner.Seal(t.Context(), next, key); !errors.Is(err, ErrStale) || entry != (Entry{}) {
		t.Fatalf("displaced controller received a positive result: %+v, error %v", entry, err)
	}
	if entry, err := owner.Seal(t.Context(), newer, key); err != nil || entry.State != Fenced || backend.fences.Load() != 1 {
		t.Fatalf("latest controller did not recover the original fence: %+v, error %v", entry, err)
	}
}

var fixtureDefinition = "sha256:" + strings.Repeat("1", 64)

func TestOwnerDeniedNewDispatchPreservesHistoricalRun(t *testing.T) {
	owner, ledger, backend, gate, key := newJobFixture(t)
	owner.authority = deniedNewRunAuthority{}
	ctx := t.Context()
	if _, err := owner.Start(ctx, gate, key, fixtureDefinition); !errors.Is(err, ErrDenied) {
		t.Fatalf("new Job with closed admission: %v", err)
	}
	if got, err := ledger.Read(ctx, key); got != nil || err != nil || backend.starts.Load() != 0 {
		t.Fatalf("denied Job caused a reservation or dispatch: %+v, %v", got, err)
	}
	plan, _, err := (fixtureAuthority{}).Plan(ctx, gate, key, fixtureDefinition)
	if err != nil {
		t.Fatal(err)
	}
	ticket, _, err := renderTicket(gate, key, fixtureDefinition, plan)
	if err != nil {
		t.Fatal(err)
	}
	historical := Entry{Ticket: ticket, State: Created, Object: Physical{UID: "historical-uid", Kind: PhysicalRun}}
	ledger.entry = &historical
	if got, err := owner.Start(ctx, gate, key, fixtureDefinition); err != nil || got != historical || backend.starts.Load() != 0 {
		t.Fatalf("historical run replay = %+v, %v", got, err)
	}
}

func newJobFixture(t *testing.T) (*Owner, *fixtureJournal, *fixtureBackend, Gate, Key) {
	t.Helper()
	addr := store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "application", EnvironmentID: "environment"}
	scope := Scope{InstallationID: "installation", OwnerID: "owner", TargetID: "slot", Address: addr}
	gate := Gate{Scope: scope, Pair: Pair{Generation: 1, Revision: 1, TargetsDigest: fixtureDefinition}, ControllerID: "old-controller", Open: true}
	ledger := &fixtureJournal{gate: gate}
	backend := new(fixtureBackend)
	owner, err := NewOwner(scope, ledger, backend, fixtureAuthority{})
	if err != nil {
		t.Fatal(err)
	}
	return owner, ledger, backend, gate, Key{InstallationID: scope.InstallationID, Address: addr, ComponentID: "worker", RunKey: "R1"}
}

func successor(gate Gate) Gate {
	gate.Pair.Generation++
	gate.ControllerID = "successor"
	gate.Open = false
	return gate
}

type fixtureJournal struct {
	mu                              sync.Mutex
	gate                            Gate
	activation                      string
	entry                           *Entry
	loseReservation, loseFenceClaim bool
}

func (j *fixtureJournal) Read(context.Context, Key) (*Entry, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.entry == nil {
		return nil, nil
	}
	entry := *j.entry
	return &entry, nil
}

func (j *fixtureJournal) ReadGate(context.Context, Scope) (*Gate, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	gate := j.gate
	return &gate, nil
}

func (j *fixtureJournal) ReadOpenActivation(_ context.Context, gate Gate) (string, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if gate != j.gate || !gate.Open {
		return "", ErrStale
	}
	return j.activation, nil
}

func (j *fixtureJournal) ReadClosedFence(_ context.Context, gate Gate) (ClosedFence, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.gate != gate || j.gate.Open {
		return ClosedFence{}, ErrStale
	}
	if j.entry != nil && j.entry.State != Fenced {
		return ClosedFence{}, ErrDenied
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	return ClosedFence{Gate: gate, ReadyAt: now.Add(-time.Second), MeasuredAt: now, EvidenceRef: "fence-" + strings.Repeat("1", 64)}, nil
}

func (j *fixtureJournal) Reserve(_ context.Context, ticket Ticket, admission PolicyAdmission) (Entry, bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.gate.Open || j.gate.Pair != ticket.Pair {
		return Entry{}, false, ErrStale
	}
	if j.entry != nil {
		return *j.entry, false, nil
	}
	j.entry = &Entry{Ticket: ticket, State: Reserved, Admission: admission}
	if j.loseReservation {
		return Entry{}, false, ErrUnavailable
	}
	return *j.entry, true, nil
}

func (j *fixtureJournal) Resolve(_ context.Context, ticket Ticket, object Physical) (Entry, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.entry.Ticket != ticket || (j.entry.State != Reserved && j.entry.Object != object) {
		return Entry{}, ErrConflict
	}
	j.entry.Object = object
	if object.Kind == PhysicalRun {
		j.entry.State = Created
	} else {
		j.entry.State = Fenced
	}
	return *j.entry, nil
}

func (j *fixtureJournal) Close(_ context.Context, gate Gate) (Gate, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.gate = gate
	return gate, nil
}

func (j *fixtureJournal) Open(_ context.Context, gate Gate, permit OpeningPermit) (Gate, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !permit.valid() || !permit.Admission.matches(gate) {
		return Gate{}, ErrInvalid
	}
	if j.entry != nil && j.entry.State != Fenced {
		return Gate{}, ErrStale
	}
	gate.Open = true
	j.gate = gate
	j.activation = permit.Admission.ActivationBundleDigest
	return gate, nil
}

func (j *fixtureJournal) Pending(context.Context, Scope) ([]Entry, error) {
	entry, err := j.Read(context.Background(), Key{})
	if err != nil || entry == nil || entry.State == Fenced {
		return nil, err
	}
	return []Entry{*entry}, nil
}

func (j *fixtureJournal) ClaimFence(_ context.Context, gate Gate, ticket Ticket) (bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.gate != gate || j.entry.Ticket != ticket {
		return false, ErrStale
	}
	if j.entry.FenceClaimed {
		return false, nil
	}
	j.entry.FenceClaimed = true
	if j.loseFenceClaim {
		return false, ErrUnavailable
	}
	return true, nil
}

type fixtureBackend struct {
	mu                sync.Mutex
	object            Physical
	beforeCreate      func(context.Context) error
	beforeFence       func(context.Context)
	prepareFenceErr   error
	invalidTemplate   bool
	loseStartResponse bool
	starts, fences    atomic.Int32
}

func (b *fixtureBackend) ValidateRun(Ticket, json.RawMessage) error {
	if b.invalidTemplate {
		return ErrDenied
	}
	return nil
}

func (b *fixtureBackend) Read(context.Context, Ticket) (Physical, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.object.UID == "" {
		return Physical{}, ErrSlotEmpty
	}
	return b.object, nil
}

func (b *fixtureBackend) Create(ctx context.Context, _ Ticket, _ json.RawMessage) error {
	b.starts.Add(1)
	if b.beforeCreate != nil {
		if err := b.beforeCreate(ctx); err != nil {
			return err
		}
	}
	if err := b.install(Physical{UID: "original-uid", Kind: PhysicalRun}); err != nil {
		return err
	}
	if b.loseStartResponse {
		return ErrUnavailable
	}
	return nil
}

func (b *fixtureBackend) PrepareFence(context.Context, Ticket) (func(context.Context) error, error) {
	if b.prepareFenceErr != nil {
		return nil, b.prepareFenceErr
	}
	return func(ctx context.Context) error {
		b.fences.Add(1)
		if b.beforeFence != nil {
			b.beforeFence(ctx)
		}
		return b.install(Physical{UID: "sentinel-uid", Kind: PhysicalFence})
	}, nil
}

func (b *fixtureBackend) install(object Physical) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.object.UID != "" {
		return ErrConflict
	}
	b.object = object
	return nil
}

type fixtureAuthority struct{}

type deniedNewRunAuthority struct{ fixtureAuthority }

func (deniedNewRunAuthority) Plan(context.Context, Gate, Key, string) (Plan, PolicyAdmission, error) {
	return Plan{}, PolicyAdmission{}, ErrDenied
}

type failingSealAuthority struct {
	fixtureAuthority
	checks int
}

func (a *failingSealAuthority) AuthorizeGate(_ context.Context, action Action, _ Gate) error {
	if action == SealRun {
		a.checks++
		if a.checks == 2 {
			return ErrUnavailable
		}
	}
	return nil
}

func (fixtureAuthority) AuthorizeGate(context.Context, Action, Gate) error { return nil }

func (fixtureAuthority) ReadOpenActivation(context.Context, Gate) (string, error) { return "", nil }

func (fixtureAuthority) ReadFenceTransition(context.Context, Gate) (*fenceproof.TransitionIntent, error) {
	return nil, nil
}

func (fixtureAuthority) AuthorizeOpen(_ context.Context, gate Gate, _ BarrierSubmission) (OpeningPermit, error) {
	return OpeningPermit{ExpiresAt: time.Now().UTC().Add(time.Minute).Truncate(time.Second),
		BarrierDigest: fixtureDefinition, Admission: PolicyAdmission{Gate: gate}}, nil
}

func (fixtureAuthority) AuthorizeRun(context.Context, Gate, Key, string) error { return nil }

func (fixtureAuthority) AuthorizeDispatch(context.Context, PolicyAdmission, Key, string) error {
	return nil
}

func (fixtureAuthority) Plan(_ context.Context, gate Gate, key Key, _ string) (Plan, PolicyAdmission, error) {
	return Plan{Slot: Slot{ClusterID: "cluster", Namespace: key.Address.AccountID, NamespaceUID: "namespace-uid"},
		ImageDigest: fixtureDefinition, PodTemplate: json.RawMessage(`{"spec":{"restartPolicy":"Never"}}`)}, PolicyAdmission{Gate: gate}, nil
}
