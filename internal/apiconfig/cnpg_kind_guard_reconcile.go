// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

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
		w.challenge, w.signed, w.attempted = nil, nil, false
		if now.Add(4*time.Second).After(state.WitnessUntil) && w.armed(ctx) {
			_, _ = w.client(ctx, cnpgGuardStateRequest{Action: "witness", ExchangeID: state.ExchangeID})
		}
		return idle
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
		if w.signed != nil {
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
