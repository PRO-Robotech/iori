// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestCNPGKindGuardCollectsOnlyAfterAConfirmedClaim(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		challenge := guardTestChallenge()
		lease := &dbordereffect.CNPGSignedWriterGuardLease{Lease: dbordereffect.CNPGWriterGuardLease{ValidUntil: time.Now().Add(time.Minute)}}
		lease.Lease.Probes[0].Nonce = challenge.Nonces[0]
		claim := ""
		requested, confirmed, delivered, probes, claimCalls := false, false, false, 0, 0
		call := func(_ context.Context, q cnpgGuardStateRequest) (cnpgGuardStateResponse, error) {
			switch q.Action {
			case "read":
				if conflict && claimCalls > 0 || delivered {
					return cnpgGuardStateResponse{Signed: lease, ExchangeID: challenge.Nonces[0]}, nil
				}
				if requested {
					return cnpgGuardStateResponse{Requested: true, Challenge: &challenge, ExchangeID: challenge.Nonces[0]}, nil
				}
			case "request":
				requested = true
			case "claim":
				claimCalls++
				if conflict {
					return cnpgGuardStateResponse{}, store.ErrCNPGKindWriterGuardConflict
				}
				if claim == "" {
					claim = q.Claim
					return cnpgGuardStateResponse{}, dborderowner.ErrUnavailable
				}
				if claim != q.Claim || q.ExchangeID != challenge.Nonces[0] || probes != 0 {
					t.Fatal("claim retry or probe ordering changed")
				}
				confirmed = true
			case "receipts":
				if !confirmed || probes != 1 || q.Claim != claim || !validCNPGGuardReceipts(q.Receipts, q.ExchangeID, time.Now()) {
					t.Fatal("receipt did not match the confirmed writer")
				}
				if !delivered {
					delivered = true
					return cnpgGuardStateResponse{}, dborderowner.ErrUnavailable
				}
			default:
				t.Fatal("unexpected guard action", q.Action)
			}
			return cnpgGuardStateResponse{}, nil
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		got, err := readCNPGKindLease(ctx, call, func(_ context.Context, c dbordereffect.CNPGGuardChallenge) ([]dbordereffect.CNPGGuardReceipt, error) {
			probes++
			if !confirmed || !sameCNPGGuardChallenge(&c, &challenge) {
				t.Fatal("an unconfirmed or changed challenge reached the writer")
			}
			return guardTestReceipts(c), nil
		})
		cancel()
		if err != nil || got.Lease.Probes[0].Nonce != challenge.Nonces[0] || (!conflict && (probes != 1 || claimCalls != 2)) ||
			(conflict && (probes != 0 || claimCalls != 1)) {
			t.Fatalf("unexpected guard results (conflict=%v): %d probes, %d claims, %v", conflict, probes, claimCalls, err)
		}
	}
}

func TestCNPGKindGuardStatePeerActionsAreSeparated(t *testing.T) {
	for _, test := range []struct {
		action          string
		writer, witness bool
	}{
		{"read", true, true}, {"request", true, false}, {"open", false, true}, {"claim", true, false}, {"receipts", true, false},
		{"lease", false, true}, {"witness", false, true}, {"unknown", false, false},
	} {
		t.Run(test.action, func(t *testing.T) {
			q := cnpgGuardStateRequest{Action: test.action, Nonce: uuid.NewString()}
			challenge := guardTestChallenge()
			if test.action != "read" && test.action != "request" {
				q.ExchangeID = challenge.Nonces[0]
			}
			switch test.action {
			case "open":
				q.Challenge = &challenge
			case "claim":
				q.Claim = uuid.NewString()
			case "receipts":
				q.Claim, q.Receipts = uuid.NewString(), guardTestReceipts(challenge)
			case "lease":
				q.Signed = &dbordereffect.CNPGSignedWriterGuardLease{}
			}
			if q.allowed(false) != test.writer || q.allowed(true) != test.witness {
				t.Fatal("action crossed an enrolled peer boundary")
			}
		})
	}
}

type fixtureCNPGGuardWitness struct {
	challenge        dbordereffect.CNPGGuardChallenge
	signed           dbordereffect.CNPGSignedWriterGuardLease
	begins, finishes int
}

func (w *fixtureCNPGGuardWitness) Begin(context.Context) (dbordereffect.CNPGGuardChallenge, error) {
	w.begins++
	return w.challenge, nil
}

func (w *fixtureCNPGGuardWitness) Finish(context.Context, []dbordereffect.CNPGGuardReceipt) (dbordereffect.CNPGSignedWriterGuardLease, error) {
	w.finishes++
	return w.signed, nil
}

func TestCNPGKindGuardReconcilesExactChallengeAcrossLostReplies(t *testing.T) {
	fixture := fixtureCNPGGuardWitness{challenge: guardTestChallenge()}
	fixture.signed.Lease.Probes[0].Nonce = fixture.challenge.Nonces[0]
	state := cnpgGuardStateResponse{Requested: true}
	openRequests, leaseRequests, heartbeats := 0, 0, 0
	call := func(_ context.Context, req cnpgGuardStateRequest) (cnpgGuardStateResponse, error) {
		switch req.Action {
		case "read":
			return state, nil
		case "open":
			openRequests++
			if req.ExchangeID != fixture.challenge.Nonces[0] || !sameCNPGGuardChallenge(req.Challenge, &fixture.challenge) {
				t.Fatal("lost reply changed the open request")
			}
		case "lease":
			leaseRequests++
			if req.ExchangeID != fixture.challenge.Nonces[0] || req.Signed.Lease.Probes[0].Nonce != req.ExchangeID {
				t.Fatal("lost response changed the signed lease")
			}
		case "witness":
			heartbeats++
			return cnpgGuardStateResponse{}, nil
		default:
			t.Fatal("unexpected action", req.Action)
		}
		return cnpgGuardStateResponse{}, dborderowner.ErrUnavailable
	}
	armed := true
	worker := cnpgKindGuardReconciler{ready: func() bool { return true }, armed: func(context.Context) bool { return armed },
		openClient:  func() (cnpgGuardStateCall, error) { return call, nil },
		openWitness: func(context.Context) (cnpgGuardWitness, error) { return &fixture, nil }}
	worker.step(t.Context())
	worker.step(t.Context())
	state.Challenge, state.ExchangeID = &fixture.challenge, fixture.challenge.Nonces[0]
	state.Receipts = guardTestReceipts(fixture.challenge)
	worker.step(t.Context())
	worker.step(t.Context())
	// A new process cannot take over the previous witness's transcript.
	restarted := cnpgKindGuardReconciler{ready: worker.ready, armed: worker.armed, openClient: worker.openClient, openWitness: worker.openWitness}
	restarted.step(t.Context())
	state.Challenge, state.Signed, state.WitnessUntil = nil, &fixture.signed, time.Now().Add(time.Second)
	armed = false
	restarted.step(t.Context())
	if heartbeats != 0 {
		t.Fatal("unarmed audit renewed the witness's lifetime")
	}
	armed = true
	restarted.step(t.Context())
	if fixture.begins != 1 || fixture.finishes != 1 || openRequests != 2 || leaseRequests != 2 || heartbeats != 1 {
		t.Fatalf("unexpected reconciliation: begin %d, finish %d, open %d, lease %d, witness %d",
			fixture.begins, fixture.finishes, openRequests, leaseRequests, heartbeats)
	}
}

func TestCNPGKindGuardCallerTimeoutDoesNotRestartProbeSet(t *testing.T) {
	firstCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	signed := &dbordereffect.CNPGSignedWriterGuardLease{Lease: dbordereffect.CNPGWriterGuardLease{ValidUntil: time.Now().Add(time.Minute)}}
	id := uuid.NewString()
	signed.Lease.Probes[0].Nonce = id
	read := boundedCNPGKindLeaseReader(time.Second, func(call context.Context, req cnpgGuardStateRequest) (cnpgGuardStateResponse, error) {
		close(entered)
		defer close(finished)
		select {
		case <-release:
			return cnpgGuardStateResponse{Signed: signed, ExchangeID: id}, nil
		case <-call.Done():
			return cnpgGuardStateResponse{}, call.Err()
		}
	}, nil)
	result := make(chan error, 1)
	go func() { _, err := read(firstCtx); result <- err }()
	<-entered
	cancel()
	if err := <-result; !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatal("timed out caller obtained a guard lease")
	}
	secondCtx, cancelSecond := context.WithCancel(t.Context())
	defer cancelSecond()
	go func() { _, err := read(secondCtx); result <- err }()
	cancelSecond()
	if err := <-result; !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatal("cancelled caller obtained a guard lease")
	}
	close(release)
	<-finished
}

func guardTestChallenge() dbordereffect.CNPGGuardChallenge {
	return dbordereffect.CNPGGuardChallenge{Nonces: []string{uuid.NewString(), uuid.NewString(), uuid.NewString()},
		ExpiresAt: time.Now().Add(5 * time.Second).UTC().Truncate(time.Microsecond)}
}

func guardTestReceipts(challenge dbordereffect.CNPGGuardChallenge) []dbordereffect.CNPGGuardReceipt {
	now := time.Now().UTC()
	result := make([]dbordereffect.CNPGGuardReceipt, 3)
	for i, nonce := range challenge.Nonces {
		result[i] = dbordereffect.CNPGGuardReceipt{Nonce: nonce, AuditID: uuid.NewString(), HTTPStatus: http.StatusForbidden,
			StartedAt: now, FinishedAt: now, Response: []byte(`{"reason":"Forbidden"}`)}
	}
	return result
}
