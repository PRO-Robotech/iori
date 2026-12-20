// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestCNPGKindQualificationWorkerNeverRepeatsAClaimedProbe(t *testing.T) {
	for _, contested := range []bool{true, false} {
		selector := cnpgKindQualificationSelector{Request: dbordereffect.CNPGQualificationRequest{Nonce: uuid.NewString()},
			ExpiresAt: time.Now().Add(2 * time.Second)}
		var claimant string
		claims, publishes, captures := 0, 0, 0
		call := func(_ context.Context, packet cnpgKindQualificationStateRequest) (cnpgKindQualificationStateResponse, error) {
			if packet.Selector == nil || *packet.Selector != selector {
				t.Fatal("worker changed the exact selector or its deadline")
			}
			switch packet.Action {
			case "claim":
				claims++
				if contested {
					return cnpgKindQualificationStateResponse{}, store.ErrCNPGKindQualificationConflict
				}
				if claimant == "" {
					claimant = packet.Claim
					return cnpgKindQualificationStateResponse{}, dborderowner.ErrUnavailable
				}
				if claimant != packet.Claim || captures != 0 {
					t.Fatal("reissued the claim or dispatched before confirmation")
				}
			case "publish":
				publishes++
				if captures != 1 || packet.Claim != claimant || packet.Capture == nil || packet.Capture.Capture.Request != selector.Request {
					t.Fatal("publication failed to bind the captured request")
				}
				if publishes == 1 {
					return cnpgKindQualificationStateResponse{}, dborderowner.ErrUnavailable
				}
			default:
				t.Fatalf("unexpected qualification action %s", packet.Action)
			}
			return cnpgKindQualificationStateResponse{}, nil
		}
		worker := cnpgKindQualificationWorker{ready: func() bool { return true }, capture: func(_ context.Context, req dbordereffect.CNPGQualificationRequest) (dbordereffect.SignedCNPGQualificationCapture, error) {
			captures++
			return dbordereffect.SignedCNPGQualificationCapture{Capture: dbordereffect.CNPGQualificationCapture{Request: req}}, nil
		}}
		ctx, cancel := context.WithDeadline(t.Context(), selector.ExpiresAt)
		worker.collect(ctx, call, selector)
		cancel()
		if contested && (claims != 1 || captures != 0 || publishes != 0) || !contested && (claims != 2 || captures != 1 || publishes != 2) {
			t.Fatalf("unexpected qualification transcript: claim %d, capture %d, publish %d", claims, captures, publishes)
		}
	}
}

func TestCNPGKindQualificationStateRequiresTheInstalledActorLane(t *testing.T) {
	q := cnpgKindQualificationSelector{Request: dbordereffect.CNPGQualificationRequest{Nonce: uuid.NewString()}}
	capture := dbordereffect.SignedCNPGQualificationCapture{}
	for _, check := range []struct {
		action          string
		caller, witness bool
	}{
		{"request", true, false}, {"read", true, false}, {"pending", false, true}, {"claim", false, true}, {"publish", false, true},
	} {
		packet := cnpgKindQualificationStateRequest{Action: check.action, Selector: &q}
		switch check.action {
		case "pending":
			packet.Selector = nil
		case "claim":
			packet.Claim = uuid.NewString()
		case "publish":
			packet.Claim, packet.Capture = uuid.NewString(), &capture
		}
		if packet.allowed(false) != check.caller || packet.allowed(true) != check.witness {
			t.Fatalf("action %s escaped its identity lane", check.action)
		}
	}
	act := cnpgKindQualificationAuthority{}
	for _, witness := range []bool{false, true} {
		if _, err := act.exchange(t.Context(), cnpgGuardStatePeer{}, witness, cnpgKindCaptureCaller, cnpgKindQualificationStateRequest{Action: "pending", Nonce: "not-a-nonce"}); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatal("unbound packet reached the capture state", err)
		}
	}
}
