// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
)

type lateProofWAL struct {
	*fixtureWAL
	releaseAt time.Time
	late      int
}

func (w *lateProofWAL) Confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if !w.releaseAt.IsZero() {
		// Simulate an acknowledgement that arrives after local COMMIT and after
		// the proof deadline, even when the caller's context has been cancelled.
		time.Sleep(time.Until(w.releaseAt))
		w.releaseAt = time.Time{}
		w.late++
	}
	return w.fixtureWAL.Confirm(ctx, approval, boundary)
}

func TestDatabaseOrderProofDeadlineBoundsLateWALPostgres(t *testing.T) {
	ctx := t.Context()
	owner, _, _, wal, scope := effectFenceFixture(t)
	delayed := &lateProofWAL{fixtureWAL: wal}
	owner.wal = delayed
	admission := Admission{Key: Key{Scope: scope, RequestID: "late-wal"}, Class: spec.DatabaseClassPostgresSmall,
		AttemptID: effectTestUID(203), DecisionID: effectTestUID(204), ControllerSubjectID: "service_account:controller",
		AssignmentGeneration: 1, SpecRevision: 2, SpecDigest: digest([]byte("spec")), ProtectedTargetsDigest: digest([]byte("targets"))}
	first, renewal := fixtureProof("late proof", admission), fixtureProof("fresh proof", admission)
	owner.config.VerifyAdmission = func(_ context.Context, fact Admission, proof []byte) (ProofVerification, error) {
		if fact != admission {
			return ProofVerification{}, nil
		}
		if bytes.Equal(proof, first) {
			until := time.Now().Add(time.Second)
			delayed.releaseAt = until.Add(25 * time.Millisecond)
			return ProofVerification{ValidUntil: until}, nil
		}
		return fixtureProofVerification(bytes.Equal(proof, renewal))
	}
	if accepted, err := owner.Accept(ctx, admission, first); !errors.Is(err, ErrUnavailable) || accepted != (AcceptedOrder{}) || delayed.late != 1 {
		t.Fatalf("late WAL confirmation acknowledged the expired admission: late=%d error=%v", delayed.late, err)
	}
	prior, err := owner.Find(ctx, admission.Key)
	if err != nil || prior.Accepted.Admission != admission || prior.Accepted.EvidenceDigest != digest(first) {
		t.Fatalf("the next WAL-confirmed read did not recover the exact indeterminate acceptance: %v", err)
	}
	accepted, err := owner.Accept(ctx, admission, renewal)
	if err != nil || accepted != prior.Accepted {
		t.Fatalf("fresh reauthorization did not recover the immutable accepted decision: %v", err)
	}
}

func TestDatabaseOrderProofDeadlineBoundsWaitForCloseLockPostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	owner, _, verifiers, _, scope := effectFenceFixture(t)
	order := acceptEffectOrder(t, owner, scope, "wait-for-close", 211)
	tx, err := owner.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := lockEffectOrder(ctx, tx, order); err != nil {
		t.Fatal(err)
	}
	verified := make(chan time.Time, 1)
	proof := fixtureProof("close", order)
	verifiers.VerifyClose = func(_ context.Context, fact EffectOrder, raw []byte) (ProofVerification, error) {
		if fact != order || !bytes.Equal(raw, proof) {
			return ProofVerification{}, nil
		}
		until := time.Now().Add(time.Second)
		verified <- until
		return ProofVerification{ValidUntil: until}, nil
	}
	fence, err := OpenEffectFence(ctx, owner, verifiers)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() {
		_, err := fence.Close(ctx, order, proof)
		closed <- err
	}()
	select {
	case until := <-verified:
		time.Sleep(time.Until(until) + 25*time.Millisecond)
	case err := <-closed:
		t.Fatalf("closure never reached proof verification: %v", err)
	case <-ctx.Done():
		t.Fatal("timed out waiting for the closure verifier")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-closed:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expired proof closed the order after a blocked row operation: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for the expired closure")
	}
	drain, err := fence.Drain(ctx, order)
	if err != nil || !drain.ClosedAt.IsZero() {
		t.Fatalf("expired proof left a durable closure: %v", err)
	}
}
