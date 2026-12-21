// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/store"
)

type cnpgKindQualificationWorker struct {
	pollPublished bool
	ready         func() bool
	open          func() (cnpgKindQualificationCall, error)
	capture       func(context.Context, dbordereffect.CNPGQualificationRequest) (dbordereffect.SignedCNPGQualificationCapture, error)
	metadata      func(context.Context, cnpgKindQualificationSelector) (cnpgKindTLSMetadataProof, error)
	material      func(context.Context, cnpgKindQualificationSelector) (cnpgKindMaterialEvidence, error)
}

func (w cnpgKindQualificationWorker) run(ctx context.Context) error {
	var client cnpgKindQualificationCall
	for ctx.Err() == nil {
		delay := time.Second
		if w.pollPublished {
			delay = cnpgKindGuardPoll
		}
		if w.ready() {
			if client == nil {
				client, _ = w.open()
			}
			if client != nil && w.step(ctx, client) {
				delay = cnpgKindGuardPoll
			}
		}
		if !waitCNPGGuard(ctx, delay) {
			break
		}
	}
	return nil
}

func (w cnpgKindQualificationWorker) step(ctx context.Context, client cnpgKindQualificationCall) bool {
	reply, err := client(ctx, cnpgKindQualificationStateRequest{Action: "pending"})
	if err != nil || len(reply.Pending) == 0 || len(reply.Pending) > 4 || reply.hasProof() {
		return false
	}
	for _, selector := range reply.Pending {
		work, cancel := context.WithDeadline(ctx, selector.ExpiresAt)
		w.collect(work, client, selector)
		cancel()
	}
	return true
}

func (w cnpgKindQualificationWorker) collect(ctx context.Context, client cnpgKindQualificationCall, selector cnpgKindQualificationSelector) {
	id, err := uuid.NewRandom()
	if err != nil {
		return
	}
	packet := cnpgKindQualificationStateRequest{Action: "claim", Selector: &selector, Claim: id.String()}
	// Only an exact confirmed claim permits a dry-run. A restarted capture
	// uses a new claimant and cannot reissue a probe with the same nonce.
	for ctx.Err() == nil {
		_, err := client(ctx, packet)
		if err == nil {
			break
		}
		if errors.Is(err, store.ErrCNPGKindQualificationConflict) || !waitCNPGGuard(ctx, cnpgKindGuardPoll) {
			return
		}
	}
	if ctx.Err() != nil {
		return
	}
	packet.Action = "publish"
	switch {
	case selector.Material != nil:
		if w.material == nil {
			return
		}
		proof, err := w.material(ctx, selector)
		if err != nil {
			return
		}
		packet.Material = &proof
	case selector.Metadata != nil:
		if w.metadata == nil {
			return
		}
		metadata, err := w.metadata(ctx, selector)
		if err != nil {
			return
		}
		packet.Metadata = &metadata
	default:
		if w.capture == nil {
			return
		}
		capture, err := w.capture(ctx, selector.Request)
		if err != nil {
			return
		}
		packet.Capture = &capture
	}
	if ctx.Err() != nil || !w.ready() {
		return
	}
	for ctx.Err() == nil {
		_, err := client(ctx, packet)
		if err == nil || errors.Is(err, store.ErrCNPGKindQualificationConflict) || !waitCNPGGuard(ctx, cnpgKindGuardPoll) {
			return
		}
	}
}
