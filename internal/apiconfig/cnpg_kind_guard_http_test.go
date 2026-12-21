// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestCNPGKindOfferGuardReadsWithoutRequestingRenewal(t *testing.T) {
	id := uuid.NewString()
	witnessUntil := time.Now().Add(time.Second)
	lease := &dbordereffect.CNPGSignedWriterGuardLease{Lease: dbordereffect.CNPGWriterGuardLease{ValidUntil: time.Now().Add(90 * time.Second)}}
	lease.Lease.Probes[0].Nonce = id
	var calls []string
	published := false
	guard := cnpgKindOfferGuard{
		budget: time.Second,
		call: func(ctx context.Context, q cnpgGuardStateRequest) (cnpgGuardStateResponse, error) {
			calls = append(calls, q.Action)
			if q.Action == "request" {
				published = true
			}
			if published && q.Action == "read" {
				return cnpgGuardStateResponse{Signed: lease, ExchangeID: id, WitnessUntil: witnessUntil}, nil
			}
			return cnpgGuardStateResponse{}, ctx.Err()
		},
	}
	if _, err := guard.readLease(t.Context()); !errors.Is(err, dborderowner.ErrUnavailable) || !slices.Equal(calls, []string{"read"}) {
		t.Fatalf("observation initiated a guard exchange: %v %v", calls, err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	guard.renew(cancelled)
	if len(calls) != 1 {
		t.Fatalf("cancelled renewal contacted the guard: %v", calls)
	}
	guard.renew(t.Context())
	guard.join()
	if want := []string{"read", "read", "request", "read"}; !slices.Equal(calls, want) {
		t.Fatalf("renewal did not use the installed exchange: %v", calls)
	}
	if _, err := guard.readLease(t.Context()); err != nil || guard.needsRenewal {
		t.Fatalf("current signed lease missing from offer observation: %v", err)
	}
	published = false
	_, _ = guard.readLease(t.Context())
	before := len(calls)
	guard.renew(t.Context())
	if len(calls) != before {
		t.Fatalf("back-to-back guard exchanges bypassed the retry interval: %v", calls)
	}
}

func TestCNPGKindGuardCollectsOnlyAfterAConfirmedClaim(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		challenge := guardTestChallenge()
		lease := &dbordereffect.CNPGSignedWriterGuardLease{Lease: dbordereffect.CNPGWriterGuardLease{ValidUntil: time.Now().Add(90 * time.Second)}}
		lease.Lease.Probes[0].Nonce = challenge.Nonces[0]
		claim := ""
		requested, confirmed, delivered, probes, claimCalls := false, false, false, 0, 0
		call := func(_ context.Context, q cnpgGuardStateRequest) (cnpgGuardStateResponse, error) {
			switch q.Action {
			case "read":
				if conflict && claimCalls > 0 || delivered {
					return cnpgGuardStateResponse{Signed: lease, ExchangeID: challenge.Nonces[0], WitnessUntil: time.Now().Add(8 * time.Second)}, nil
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
		{"read", true, true}, {"renewal", true, true}, {"request", true, false}, {"open", false, true}, {"claim", true, false}, {"receipts", true, false},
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
	fixture.signed.Lease.ValidUntil = time.Now().Add(90 * time.Second)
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
	armed = false
	worker.step(t.Context())
	if leaseRequests != 1 {
		t.Fatal("signed retry refreshed the witness without live audit")
	}
	armed = true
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
	signed := &dbordereffect.CNPGSignedWriterGuardLease{Lease: dbordereffect.CNPGWriterGuardLease{ValidUntil: time.Now().Add(90 * time.Second)}}
	id := uuid.NewString()
	signed.Lease.Probes[0].Nonce = id
	read := boundedCNPGKindLeaseReader(time.Second, func(call context.Context, req cnpgGuardStateRequest) (cnpgGuardStateResponse, error) {
		close(entered)
		defer close(finished)
		select {
		case <-release:
			return cnpgGuardStateResponse{Signed: signed, ExchangeID: id, WitnessUntil: time.Now().Add(8 * time.Second)}, nil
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

func TestCNPGKindOfferGuardRefreshDoesNotBlockReadsAndJoinsOnCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		id := uuid.NewString()
		signed := &dbordereffect.CNPGSignedWriterGuardLease{}
		signed.Lease.Probes[0].Nonce = id
		signed.Lease.ValidUntil = time.Now().Add(64 * time.Second)
		started := make(chan string, 2)
		exited := make(chan struct{})
		g := cnpgKindOfferGuard{budget: 25 * time.Second}
		g.call = func(ctx context.Context, q cnpgGuardStateRequest) (cnpgGuardStateResponse, error) {
			if q.Action == "read" {
				return cnpgGuardStateResponse{ExchangeID: id, Signed: signed, WitnessUntil: time.Now().Add(7 * time.Second)}, nil
			}
			if q.Action != "renewal" {
				t.Errorf("unnecessary action %q", q.Action)
			}
			started <- q.ExchangeID
			<-ctx.Done()
			close(exited)
			return cnpgGuardStateResponse{}, ctx.Err()
		}
		for range 4 {
			if _, err := g.readLease(ctx); err != nil || !g.needsRenewal {
				t.Fatal("renewal displaced a usable lease", err)
			}
			g.renew(ctx)
			time.Sleep(time.Second)
		}
		if len(started) != 1 || <-started != id {
			t.Fatal("expected one exchange against the current nonce")
		}
		stop()
		g.join()
		select {
		case <-exited:
		default:
			t.Fatal("offer controller left an exchange behind")
		}
	})
}

type slowCNPGGuardWitness struct{ fixtureCNPGGuardWitness }

func (w *slowCNPGGuardWitness) Finish(ctx context.Context, receipts []dbordereffect.CNPGGuardReceipt) (dbordereffect.CNPGSignedWriterGuardLease, error) {
	time.Sleep(10 * time.Second)
	return w.fixtureCNPGGuardWitness.Finish(ctx, receipts)
}

func TestCNPGKindGuardKeepsActiveWitnessDuringSuccessorCapture(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nonce := uuid.NewString()
		signed := &dbordereffect.CNPGSignedWriterGuardLease{}
		signed.Lease.Probes[0].Nonce = nonce
		signed.Lease.ValidUntil = time.Now().Add(64 * time.Second)
		active := cnpgGuardStateResponse{Requested: true, Signed: signed, ExchangeID: nonce, WitnessUntil: time.Now().Add(8 * time.Second)}
		next := guardTestChallenge()
		next.ExpiresAt = time.Now().Add(24 * time.Second)
		witness := &slowCNPGGuardWitness{fixtureCNPGGuardWitness{challenge: next}}
		witness.signed.Lease.Probes[0].Nonce = next.Nonces[0]
		witness.signed.Lease.ValidUntil = time.Now().Add(100 * time.Second)
		pending := cnpgGuardStateResponse{Requested: true}
		var heartbeats, promoted int
		call := func(_ context.Context, q cnpgGuardStateRequest) (cnpgGuardStateResponse, error) {
			switch q.Action {
			case "read":
				return active, nil
			case "renewal":
				if q.ExchangeID != nonce {
					t.Error("lost active nonce")
				}
				return pending, nil
			case "open":
				pending.ExchangeID, pending.Challenge = q.ExchangeID, q.Challenge
				pending.Receipts = guardTestReceipts(next)
			case "witness":
				if q.ExchangeID != nonce || !time.Now().Before(active.WitnessUntil) {
					t.Error("witness lapsed or touched the pending exchange")
				}
				active.WitnessUntil = time.Now().Add(8 * time.Second)
				heartbeats++
			case "lease":
				if q.ExchangeID != next.Nonces[0] || q.Signed.Lease.Probes[0].Nonce != next.Nonces[0] {
					t.Error("old nonce used for promotion")
				}
				promoted++
			default:
				t.Errorf("unexpected action %q", q.Action)
			}
			return cnpgGuardStateResponse{}, nil
		}
		w := cnpgKindGuardReconciler{client: call, witness: witness,
			ready: func() bool { return true }, armed: func(context.Context) bool { return true }}
		w.step(t.Context())
		w.step(t.Context())
		if heartbeats < 4 || promoted != 1 || witness.begins != 1 || witness.finishes != 1 {
			t.Fatalf("heartbeats=%d promoted=%d begin=%d finish=%d", heartbeats, promoted, witness.begins, witness.finishes)
		}
	})
}
