// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
)

func TestPostgresJobOwnerClosesDelayedLaunchAcrossPools(t *testing.T) {
	config, _ := postgresJobLedgerFixture(t)
	wal := new(postgresJobLedgerWAL)
	first := openPostgresJobLedger(t, config, wal)
	second := openPostgresJobLedger(t, config, wal)
	gate, fixture := postgresJobTestTicket("owner")
	next := nextPostgresJobGate(gate)
	slot := fixture.Slot
	slot.Name = JobName(fixture.Key)
	backend := &fixtureFenceDispatchBackend{fixtureBackend: new(fixtureBackend), checkDispatch: func(ctx context.Context, auditID string) error {
		entry, err := first.ReadSlot(ctx, slot)
		if err != nil || entry == nil || !entry.FenceClaimed || entry.FenceDispatch.Gate != next ||
			entry.FenceDispatch.AuditID != auditID || !entry.FenceDispatch.valid(entry.Ticket) {
			t.Errorf("native send did not receive the WAL-confirmed Audit-ID: %+v, %v", entry, err)
			return ErrUnavailable
		}
		return nil
	}}
	before, release := make(chan struct{}), make(chan struct{})
	backend.beforeCreate = func(ctx context.Context) error {
		close(before)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	old, err := NewOwner(gate.Scope, first, backend, fixtureAuthority{})
	if err != nil {
		t.Fatal(err)
	}
	newOwner, err := NewOwner(gate.Scope, second, backend, fixtureAuthority{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, err := old.Close(ctx, gate); err != nil {
		t.Fatal(err)
	}
	if _, err := old.MeasureClosed(ctx, gate); err != nil {
		t.Fatal(err)
	}
	opened, err := old.Open(ctx, gate, BarrierSubmission{})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := old.Start(ctx, opened, fixture.Key, fixture.DefinitionDigest)
		done <- err
	}()
	select {
	case <-before:
	case err := <-done:
		t.Fatalf("Job never reached dispatch: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	entry, err := second.ReadSlot(ctx, slot)
	if err != nil || entry == nil || entry.Ticket.Key != fixture.Key || entry.State != Reserved {
		t.Fatalf("admission could not read the reserved physical slot: %+v, %v", entry, err)
	}
	wrongNamespace := slot
	wrongNamespace.Namespace = "different-account"
	if entry, err := second.ReadSlot(ctx, wrongNamespace); entry != nil || !errors.Is(err, ErrDenied) {
		t.Fatalf("mismatched namespace name returned a reserved slot: %+v, %v", entry, err)
	}
	if _, err := newOwner.Close(ctx, next); err != nil {
		t.Fatal(err)
	}
	if _, err := newOwner.MeasureClosed(ctx, next); !errors.Is(err, ErrDenied) {
		t.Fatalf("unresolved reservation acquired a closed checkpoint: %v", err)
	}
	if _, err := newOwner.Open(ctx, next, BarrierSubmission{}); !errors.Is(err, ErrDenied) {
		t.Fatalf("unresolved reservation opened the successor: %v", err)
	}
	sealed, err := newOwner.Seal(ctx, next, fixture.Key)
	if err != nil || sealed.State != Fenced || !sealed.FenceClaimed {
		t.Fatalf("expected durable suspended witness: %+v %v", sealed, err)
	}
	if _, err := newOwner.MeasureClosed(ctx, next); err != nil {
		t.Fatal(err)
	}
	opened, err = newOwner.Open(ctx, next, BarrierSubmission{})
	if err != nil || !opened.Open {
		t.Fatalf("confirmed suspended witness did not permit opening: %+v %v", opened, err)
	}
	close(release)
	if err := <-done; !errors.Is(err, ErrStale) {
		t.Fatalf("delayed old caller received a result under the successor epoch: %v", err)
	}
	replay, err := newOwner.Start(ctx, opened, fixture.Key, fixture.DefinitionDigest)
	if err != nil || replay != sealed || backend.fences.Load() != 1 || backend.starts.Load() != 1 || wal.confirmed.Load() == 0 {
		t.Fatalf("successor did not recover the single durable result: %+v %v", replay, err)
	}
}

type fixtureFenceDispatchBackend struct {
	*fixtureBackend
	checkDispatch func(context.Context, string) error
}

func (b *fixtureFenceDispatchBackend) PrepareFenceDispatch(ctx context.Context, ticket Ticket) (func(context.Context, string) error, error) {
	send, err := b.PrepareFence(ctx, ticket)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, auditID string) error {
		if err := b.checkDispatch(ctx, auditID); err != nil {
			return err
		}
		return send(ctx)
	}, nil
}

func TestPostgresJobOwnerRecoversActiveRunAfterUnconfirmedRecognition(t *testing.T) {
	config, _ := postgresJobLedgerFixture(t)
	wal := new(postgresJobLedgerWAL)
	journal := openPostgresJobLedger(t, config, wal)
	gate, fixture := postgresJobTestTicket("owner")
	backend := new(fixtureBackend)
	authority := fixtureAuthority{}
	owner, err := NewOwner(gate.Scope, journal, backend, authority)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, err := owner.Close(ctx, gate); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.MeasureClosed(ctx, gate); err != nil {
		t.Fatal(err)
	}
	opened, err := owner.Open(ctx, gate, BarrierSubmission{})
	if err != nil {
		t.Fatal(err)
	}
	key := fixture.Key
	plan, admission, err := authority.Plan(ctx, opened, key, fixture.DefinitionDigest)
	if err != nil {
		t.Fatal(err)
	}
	ticket, template, err := renderTicket(opened, key, fixture.DefinitionDigest, plan)
	if err != nil {
		t.Fatal(err)
	}
	if _, dispatch, err := journal.Reserve(ctx, ticket, admission); err != nil || !dispatch {
		t.Fatalf("reserve = %t, %v", dispatch, err)
	}
	if err := backend.Create(ctx, ticket, template); err != nil {
		t.Fatal(err)
	}
	query := activeRunQueryFor(ticket, opened, "original-uid")
	owner.backend = &rejectWALOnActiveRunRead{Backend: backend, wal: wal}
	if err := owner.ObserveActiveRun(ctx, query); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unconfirmed native UID got %v", err)
	}
	wal.reject.Store(false)
	owner.backend = backend
	if err := owner.ObserveActiveRun(ctx, query); err != nil {
		t.Fatalf("recover retained Job after confirmation returns: %v", err)
	}
	entry, err := journal.Read(ctx, key)
	if err != nil || entry == nil || entry.State != Created || entry.Object != (Physical{Kind: PhysicalRun, UID: query.JobUID}) ||
		backend.starts.Load() != 1 {
		t.Fatalf("durable entry = %+v, %v, creates = %d", entry, err, backend.starts.Load())
	}
}

type rejectWALOnActiveRunRead struct {
	Backend
	wal *postgresJobLedgerWAL
}

func (b *rejectWALOnActiveRunRead) Read(ctx context.Context, ticket Ticket) (Physical, error) {
	actual, err := b.Backend.Read(ctx, ticket)
	if err == nil {
		b.wal.reject.Store(true)
	}
	return actual, err
}

func TestPostgresJobClosedCheckpointAndSignedEvidence(t *testing.T) {
	config, admin := postgresJobLedgerFixture(t)
	wal := new(postgresJobLedgerWAL)
	first := openPostgresJobLedger(t, config, wal)
	second := openPostgresJobLedger(t, config, wal)
	gate, _ := postgresJobTestTicket("checkpoint")
	gate.Scope.Address.ApplicationID = "iap-0123456789abcdefg"
	gate.Scope.Address.EnvironmentID = "ien-123456789abcdefgh"
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, err := first.Close(ctx, gate); err != nil {
		t.Fatal(err)
	}
	wal.reject.Store(true)
	if _, err := first.ReadClosedFence(ctx, gate); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unconfirmed checkpoint gave an observation: %v", err)
	}
	wal.reject.Store(false)
	var original time.Time
	if err := admin.QueryRow(ctx, `SELECT fence_ready_at FROM iori_job_ledger.gates WHERE `+gateKeyPredicate,
		postgresGateKeyArgs(gate.Scope)...).Scan(&original); err != nil {
		t.Fatal(err)
	}
	checkpoint, err := second.ReadClosedFence(ctx, gate)
	if err != nil || !original.Equal(checkpoint.ReadyAt) {
		t.Fatalf("second pool did not recover the WAL-visible checkpoint: %+v, %v", checkpoint, err)
	}
	if wait := time.Until(checkpoint.ReadyAt); wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	owner, err := NewOwner(gate.Scope, second, new(fixtureBackend), fixtureAuthority{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.ReadOpen(ctx, gate); !errors.Is(err, ErrStale) {
		t.Fatalf("closed checkpoint was reported open: %v", err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trusted := fenceproof.Scope{Kind: "jobs", TargetID: gate.Scope.TargetID, Mechanism: FenceMechanism}
	signer, err := fenceproof.NewSigner("job-checkpoint", "jobs", "v1", private, []fenceproof.Scope{trusted})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.AttestClosed(ctx, gate, checkpoint.ReadyAt.Add(-time.Millisecond), signer); !errors.Is(err, ErrStale) {
		t.Fatalf("point before checkpoint was attested: %v", err)
	}
	proof, err := owner.AttestClosed(ctx, gate, checkpoint.ReadyAt, signer)
	if err != nil || proof.EvidenceRef != checkpoint.EvidenceRef {
		t.Fatalf("closed evidence = %+v, %v", proof, err)
	}
	verifier, err := fenceproof.NewVerifier("job-checkpoint", []fenceproof.TrustedKey{{
		Issuer: "jobs", KeyID: "v1", PublicKey: public, Scopes: []fenceproof.Scope{trusted},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(proof.Attestation, time.Now(), fenceproof.Attempt{
		Address: fenceproof.Address(gate.Scope.Address), Generation: gate.Pair.Generation, Revision: gate.Pair.Revision,
		TargetsDigest: gate.Pair.TargetsDigest, ObservedAt: checkpoint.ReadyAt, RequestedAt: checkpoint.ReadyAt,
		Kind: trusted.Kind, TargetID: trusted.TargetID, Mechanism: trusted.Mechanism, EvidenceRef: checkpoint.EvidenceRef,
	}); err != nil {
		t.Fatalf("local signed evidence did not verify: %v", err)
	}
	opened, err := owner.Open(ctx, gate, BarrierSubmission{})
	if err != nil {
		t.Fatal(err)
	}
	if current, err := owner.ReadOpen(ctx, gate); err != nil || current != opened {
		t.Fatalf("accepted opening could not be recovered: %+v, %v", current, err)
	}
	next := nextPostgresJobGate(gate)
	if _, err := first.Close(ctx, next); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.ReadOpen(ctx, gate); !errors.Is(err, ErrStale) {
		t.Fatalf("previous opening was returned after a new epoch: %v", err)
	}
	updated, err := second.ReadClosedFence(ctx, next)
	if err != nil || updated.EvidenceRef == checkpoint.EvidenceRef || updated.ReadyAt.Before(checkpoint.ReadyAt) {
		t.Fatalf("successor reused a closed checkpoint: %+v, %v", updated, err)
	}
}

func TestPostgresJobTransitionAttestsOnlyCurrentWALConfirmedFence(t *testing.T) {
	config, _ := postgresJobLedgerFixture(t)
	wal := new(postgresJobLedgerWAL)
	first := openPostgresJobLedger(t, config, wal)
	second := openPostgresJobLedger(t, config, wal)
	previous, fixture := postgresJobTestTicket("transition")
	previous.Scope.Address.ApplicationID = "iap-00000000000000001"
	previous.Scope.Address.EnvironmentID = "ien-00000000000000001"
	fixture.Key.Address = previous.Scope.Address
	openPostgresJobGate(t, first, previous)
	previous.Open = true
	base := fixtureAuthority{}
	ctx := t.Context()
	plan, admission, err := base.Plan(ctx, previous, fixture.Key, fixture.DefinitionDigest)
	if err != nil {
		t.Fatal(err)
	}
	ticket, _, err := renderTicket(previous, fixture.Key, fixture.DefinitionDigest, plan)
	if err != nil {
		t.Fatal(err)
	}
	if _, dispatch, err := first.Reserve(ctx, ticket, admission); err != nil || !dispatch {
		t.Fatalf("reserve predecessor = %t, %v", dispatch, err)
	}
	gate := previous
	gate.Open = false
	gate.Pair.Generation++
	intent := fenceproof.TransitionIntent{
		InstallationID: gate.Scope.InstallationID, Address: fenceproof.Address(gate.Scope.Address),
		NextPolicy:                   fenceproof.TransitionPolicy{ID: "builder", Revision: "v1", Digest: fixture.DefinitionDigest, Generation: 1},
		PreviousAssignmentGeneration: previous.Pair.Generation, SuccessorGeneration: gate.Pair.Generation,
		DesiredRevision: gate.Pair.Revision, TargetsDigest: gate.Pair.TargetsDigest,
		ControllerSubjectID: gate.ControllerID, AssignmentOperationID: "ior-transition",
	}
	current := intent
	reads := 0
	authority := transitionJobAuthority{read: func(_ context.Context, requested Gate) (*fenceproof.TransitionIntent, error) {
		if requested != gate {
			t.Fatalf("authority read for %+v, want %+v", requested, gate)
		}
		reads++
		value := current
		return &value, nil
	}}
	owner, err := NewOwner(gate.Scope, second, new(fixtureBackend), authority)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scope := fenceproof.Scope{Kind: "jobs", TargetID: gate.Scope.TargetID, Mechanism: FenceMechanism}
	ordinaryKey := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	ordinary, err := fenceproof.NewSigner("job-transition", "jobs", "v1", ordinaryKey, []fenceproof.Scope{scope})
	if err != nil {
		t.Fatal(err)
	}
	transition, err := fenceproof.NewTransitionSigner(gate.Scope.InstallationID, "job-transition", "jobs", "v2", private, []fenceproof.Scope{scope})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Close(ctx, gate); err != nil {
		t.Fatal(err)
	}
	if proof, err := owner.AttestClosed(ctx, gate, time.Now().Truncate(time.Millisecond), ordinary); !errors.Is(err, ErrUnavailable) || proof.Attestation != "" {
		t.Fatalf("missing transition key emitted evidence: %+v, %v", proof, err)
	}
	owner = owner.WithTransitionSigner(transition)
	if proof, err := owner.AttestClosed(ctx, gate, time.Now().Truncate(time.Millisecond), ordinary); !errors.Is(err, ErrDenied) || proof.Attestation != "" {
		t.Fatalf("unresolved predecessor emitted evidence: %+v, %v", proof, err)
	}
	fenced, err := owner.Seal(ctx, gate, fixture.Key)
	if err != nil || fenced.State != Fenced || fenced.Object.Kind != PhysicalFence {
		t.Fatalf("retained sentinel = %+v, %v", fenced, err)
	}
	checkpoint, err := owner.MeasureClosed(ctx, gate)
	if err != nil {
		t.Fatal(err)
	}
	observed := checkpoint.ReadyAt.Truncate(time.Millisecond).Add(time.Millisecond)
	if delay := time.Until(observed); delay > 0 {
		time.Sleep(delay)
	}
	reads = 0
	wal.reject.Store(true)
	if proof, err := owner.AttestClosed(ctx, gate, observed, ordinary); !errors.Is(err, ErrUnavailable) || proof.Attestation != "" || reads != 1 {
		t.Fatalf("old checkpoint bypassed current WAL: %+v, %v; target reads %d", proof, err, reads)
	}
	wal.reject.Store(false)
	reads = 0
	owner.authority = transitionJobAuthority{read: func(ctx context.Context, gate Gate) (*fenceproof.TransitionIntent, error) {
		if reads == 1 {
			current.AssignmentOperationID = "ior-superseded"
		}
		return authority.ReadFenceTransition(ctx, gate)
	}}
	if proof, err := owner.AttestClosed(ctx, gate, observed, ordinary); !errors.Is(err, ErrStale) || proof.Attestation != "" || reads != 2 {
		t.Fatalf("changed intent emitted evidence: %+v, %v; target reads %d", proof, err, reads)
	}
	owner.authority, current = authority, intent
	proof, err := owner.AttestClosed(ctx, gate, observed, ordinary)
	if err != nil || proof.EvidenceRef != checkpoint.EvidenceRef {
		t.Fatalf("transition evidence = %+v, %v", proof, err)
	}
	verifier, err := fenceproof.NewTransitionVerifier(gate.Scope.InstallationID, "job-transition", []fenceproof.TrustedKey{{
		Issuer: "jobs", KeyID: "v2", PublicKey: public, Scopes: []fenceproof.Scope{scope},
	}})
	if err != nil {
		t.Fatal(err)
	}
	attempt := fenceproof.Attempt{
		Address: intent.Address, Generation: gate.Pair.Generation, Revision: gate.Pair.Revision, TargetsDigest: gate.Pair.TargetsDigest,
		ObservedAt: observed, RequestedAt: checkpoint.ReadyAt, Kind: scope.Kind, TargetID: scope.TargetID,
		Mechanism: scope.Mechanism, EvidenceRef: checkpoint.EvidenceRef,
	}
	verified, err := verifier.Verify(proof.Attestation, time.Now(), intent, attempt)
	if err != nil || verified.Type != fenceproof.TransitionType {
		t.Fatalf("verify trusted-build Job proof = %+v, %v", verified, err)
	}
}

type transitionJobAuthority struct {
	fixtureAuthority
	read func(context.Context, Gate) (*fenceproof.TransitionIntent, error)
}

func (a transitionJobAuthority) ReadFenceTransition(ctx context.Context, gate Gate) (*fenceproof.TransitionIntent, error) {
	return a.read(ctx, gate)
}
