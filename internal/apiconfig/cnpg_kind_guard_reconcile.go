// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

// Preparation and proof collection have separate budgets. Reserve 25s for
// setup, 30s for the challenge, then 10s for polling, delivery and clock skew.
// SQL admits an overlapping exchange at 68s and a new fence at 72s.
const cnpgKindGuardRenewBefore = cnpgKindAuditTimeout + 30*time.Second + 10*time.Second

// The capture controller alone owns a witness and its audit window. The
// central API keeps demand, challenges, receipts and signed leases. It cannot
// collect, dispatch or sign probes itself.
type cnpgGuardWitness interface {
	Begin(context.Context) (dbordereffect.CNPGGuardChallenge, error)
	Finish(context.Context, []dbordereffect.CNPGGuardReceipt) (dbordereffect.CNPGSignedWriterGuardLease, error)
}

type cnpgKindGuardReconciler struct {
	openClient  func() (cnpgGuardStateCall, error)
	openWitness func(context.Context) (cnpgGuardWitness, error)
	ready       func() bool
	armed       func(context.Context) bool
	live        func(context.Context, dbordereffect.WriterIdentity) bool

	client    cnpgGuardStateCall
	witness   cnpgGuardWitness
	challenge *dbordereffect.CNPGGuardChallenge
	attempted bool
	signed    *dbordereffect.CNPGSignedWriterGuardLease
}

func (w *cnpgKindGuardReconciler) run(ctx context.Context) error {
	for ctx.Err() == nil {
		step, cancel := context.WithTimeout(ctx, cnpgKindAuditTimeout)
		delay := w.step(step)
		cancel()
		if !waitCNPGGuard(ctx, delay) {
			break
		}
	}
	return nil
}

func (w *cnpgKindGuardReconciler) step(ctx context.Context) time.Duration {
	const idle = time.Second
	if !w.ready() {
		return idle
	}
	if w.client == nil {
		client, err := w.openClient()
		if err != nil {
			return idle
		}
		w.client = client
	}
	state, err := w.client(ctx, cnpgGuardStateRequest{Action: "read"})
	if err != nil {
		return idle
	}
	now := time.Now()
	if state.Signed != nil {
		active := state.ExchangeID
		if w.challenge != nil && w.challenge.Nonces[0] == active {
			w.challenge, w.signed, w.attempted = nil, nil, false
		}
		if now.Add(4 * time.Second).After(state.WitnessUntil) {
			w.heartbeat(ctx, active, state.Signed.Lease.Writer)
		}
		if !state.Requested || state.Signed.Lease.ValidUntil.After(now.Add(68*time.Second)) {
			return idle
		}
		// Opening or finishing a capture can take longer than the current
		// witness TTL. Keep it alive only while independent audit checks pass.
		defer w.maintainWitness(ctx, active, state.Signed.Lease)()
		state, err = w.client(ctx, cnpgGuardStateRequest{Action: "renewal", ExchangeID: active})
		if err != nil || state.Signed != nil {
			return idle
		}
		now = time.Now()
	}
	if w.challenge != nil && !now.Before(w.challenge.ExpiresAt) {
		w.challenge, w.signed, w.attempted = nil, nil, false
	}
	if state.Challenge != nil {
		if !sameCNPGGuardChallenge(state.Challenge, w.challenge) {
			// An older capture incarnation may have opened this exchange. Its
			// deadline remains fixed and its transcript can never be resumed
			// from the new process's audit collection.
			return idle
		}
		if !w.attempted && len(state.Receipts) != 0 {
			w.attempted = true
			signed, err := w.witness.Finish(ctx, state.Receipts)
			if err == nil && w.ready() {
				w.signed = &signed
			}
		}
		if w.signed != nil && w.ready() && w.armed(ctx) && ctx.Err() == nil && time.Now().Before(w.challenge.ExpiresAt) {
			// Keep the exact bytes for a WAL or transport retry. A new seal can
			// neither replace these bytes nor refresh their signed validity.
			_, _ = w.client(ctx, cnpgGuardStateRequest{Action: "lease", ExchangeID: state.ExchangeID, Signed: w.signed})
		}
		return cnpgKindGuardPoll
	}
	if !state.Requested || !w.armed(ctx) {
		return idle
	}
	if w.witness == nil {
		witness, err := w.openWitness(ctx)
		if err != nil {
			return idle
		}
		w.witness = witness
	}
	if w.challenge == nil {
		challenge, err := w.witness.Begin(ctx)
		if err != nil {
			return idle
		}
		w.challenge = &challenge
	}
	if !time.Now().Before(w.challenge.ExpiresAt) {
		return idle
	}
	_, _ = w.client(ctx, cnpgGuardStateRequest{Action: "open", ExchangeID: w.challenge.Nonces[0], Challenge: w.challenge})
	return cnpgKindGuardPoll
}

func (w *cnpgKindGuardReconciler) heartbeat(ctx context.Context, active string, writer dbordereffect.WriterIdentity) {
	if !w.ready() || ctx.Err() != nil {
		return
	}
	// The fallback also enforces a complete cut and is used by non-Kind fixtures.
	var ok bool
	if w.live != nil {
		ok = w.live(ctx, writer)
	} else {
		ok = w.armed(ctx)
	}
	if ok && ctx.Err() == nil {
		_, _ = w.client(ctx, cnpgGuardStateRequest{Action: "witness", ExchangeID: active})
	}
}

func (w *cnpgKindGuardReconciler) maintainWitness(ctx context.Context, active string, lease dbordereffect.CNPGWriterGuardLease) func() {
	lifetime, stop := context.WithDeadline(ctx, lease.ValidUntil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-lifetime.Done():
				return
			case <-ticker.C:
				w.heartbeat(lifetime, active, lease.Writer)
			}
		}
	}()
	return func() {
		stop()
		<-done
	}
}
