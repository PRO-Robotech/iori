// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/guardrender"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

const (
	ObservationBeginPath             = "/internal/v1/workload-observation/begin"
	ObservationSealPath              = "/internal/v1/workload-observation/seal"
	ObservationGuardPodClaimPath     = "/internal/v1/workload-observation/guard/pod/claim"
	maxObservationGuardBeginPacket   = workloadgrant.MaxProofBytes + 512
	maxObservationGuardOpeningsReply = (walauthority.MaxObservationSteps+1)*(observationOwnerResponseLimit+8) +
		(guardrender.MaxEnvelopeBytes+2)/3*4 + 32
)

var (
	// ErrObservationGuardDenied reports a checked denial on the installed slot.
	ErrObservationGuardDenied = errors.New("scoped Guard observation denied")
	// ErrObservationGuardConflict reports a known replay of a closed observation.
	ErrObservationGuardConflict = errors.New("scoped Guard observation conflict")
)

// ScopedGuardSlot installs the Guard role on one existing scoped observation
// slot. The callbacks run with the authenticated private attempt in context.
// Begin verifies the exact workload operation proof. Seal verifies the close
// handle, outcomes, and current target. A checked Begin denial returns
// ErrObservationGuardDenied. A known replay returns ErrObservationGuardConflict.
type ScopedGuardSlot struct {
	Profile ControllerProfile
	PodStep uint16
	Begin   func(context.Context, string) (workloadobservation.GuardOpenings, error)
	Seal    func(context.Context, string, []workloadobservation.ObservationOutcome) (bool, error)
}

type observationBeginRequest struct {
	Slot  string `json:"slot"`
	Proof string `json:"proof"`
}

type observationSealRequest struct {
	Slot        string                                   `json:"slot"`
	CloseHandle string                                   `json:"closeHandle"`
	Outcomes    []workloadobservation.ObservationOutcome `json:"outcomes"`
}

type observationSealReply struct {
	Confirmed bool `json:"confirmed"`
}

func scopedObservationPath(path string) bool {
	return path == ObservationClaimPath || path == ObservationConfirmPath ||
		path == ObservationPlanClaimPath || path == ObservationProfileClaimPath ||
		guardObservationPath(path) || projectionObservationPath(path)
}

func guardObservationPath(path string) bool {
	return path == ObservationBeginPath || path == ObservationSealPath || path == ObservationGuardPodClaimPath
}

func validGuardObservationProof(proof string) bool {
	return proof != "" && len(proof) <= workloadgrant.MaxProofBytes
}

func validGuardObservationHandle(handle string) bool {
	return handle != "" && len(handle) <= observationOwnerResponseLimit
}

func validGuardObservationOutcomes(outcomes []workloadobservation.ObservationOutcome) bool {
	return len(outcomes) > 0 && len(outcomes) <= walauthority.MaxObservationSteps
}

func validGuardOpenings(reply workloadobservation.GuardOpenings) bool {
	if !validGuardObservationHandle(reply.CloseHandle) || len(reply.Openings) == 0 ||
		len(reply.Openings) > walauthority.MaxObservationSteps || len(reply.RenderTarget) > guardrender.MaxEnvelopeBytes {
		return false
	}
	for _, opening := range reply.Openings {
		if opening == "" || len(opening) > observationOwnerResponseLimit {
			return false
		}
	}
	return true
}

func guardObservationContextLive(ctx context.Context) bool {
	deadline, bounded := ctx.Deadline()
	return ctx.Err() == nil && (!bounded || time.Now().Before(deadline))
}

func (h *ScopedObservationHandler) serveGuardObservation(w http.ResponseWriter, r *http.Request, ctx context.Context,
	peer scopedObservationPeer, actor access.Actor, raw []byte,
) {
	if !guardObservationContextLive(ctx) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	transportKey, _ := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	var result any
	var err error
	switch r.RequestURI {
	case ObservationBeginPath:
		var input observationBeginRequest
		if !decodeObservationPacket(raw, &input) || !jwsv1.ValidID(input.Slot) || !validGuardObservationProof(input.Proof) {
			observationFailure(w, http.StatusBadRequest)
			return
		}
		installed := peer.slots[input.Slot]
		slot := installed.Guard
		if slot == nil || installed.Openings.UsesSigningKey(transportKey) {
			observationFailure(w, http.StatusForbidden)
			return
		}
		var opened workloadobservation.GuardOpenings
		opened, err = slot.Begin(ctx, input.Proof)
		if err == nil {
			if !validGuardOpenings(opened) {
				observationFailure(w, http.StatusServiceUnavailable)
				return
			}
			result = opened
		}
	case ObservationGuardPodClaimPath:
		var input ObservationClaimRequest
		if !decodeObservationPacket(raw, &input) || !validGuardPodClaim(input) {
			observationFailure(w, http.StatusBadRequest)
			return
		}
		installed := peer.slots[input.Slot]
		if installed.Guard == nil || installed.Guard.PodStep != input.Step || installed.Openings.UsesSigningKey(transportKey) {
			observationFailure(w, http.StatusForbidden)
			return
		}
		var reservation string
		reservation, err = claimGuardPod(ctx, installed, input)
		result = ObservationClaimReply{Reservation: reservation}
	case ObservationSealPath:
		var input observationSealRequest
		if !decodeObservationPacket(raw, &input) || !jwsv1.ValidID(input.Slot) ||
			!validGuardObservationHandle(input.CloseHandle) || !validGuardObservationOutcomes(input.Outcomes) {
			observationFailure(w, http.StatusBadRequest)
			return
		}
		installed := peer.slots[input.Slot]
		slot := installed.Guard
		if slot == nil || installed.Openings.UsesSigningKey(transportKey) {
			observationFailure(w, http.StatusForbidden)
			return
		}
		var confirmed bool
		confirmed, err = slot.Seal(ctx, input.CloseHandle, input.Outcomes)
		if err == nil && !confirmed {
			err = ErrObservationGuardDenied
		}
		result = observationSealReply{Confirmed: confirmed}
	default:
		observationFailure(w, http.StatusNotFound)
		return
	}
	now := time.Now()
	if !guardObservationContextLive(ctx) || !actor.ExpiresAt.After(now) || !ownerhttp.PeerValidAt(*r.TLS, now) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	switch err {
	case ErrObservationGuardDenied:
		observationFailure(w, http.StatusForbidden)
		return
	case ErrObservationGuardConflict:
		observationFailure(w, http.StatusConflict)
		return
	case nil:
	default:
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	reply, err := json.Marshal(result)
	if err != nil || len(reply) > maxObservationGuardOpeningsReply || !guardObservationContextLive(ctx) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(reply)
}

func validGuardPodClaim(input ObservationClaimRequest) bool {
	return validMetadataClaim(input) && len(input.Predecessors) == 1
}

func claimGuardPod(ctx context.Context, slot ScopedObservationSlot, input ObservationClaimRequest) (string, error) {
	owner, ok := slot.Openings.PodClaimOwner(input.Step)
	if !ok {
		return "", ErrObservationGuardDenied
	}
	now := time.Now()
	opening, err := slot.Openings.Verify(now, input.Opening, owner, input.Step, input.Selector)
	if err != nil {
		return "", ErrObservationGuardDenied
	}
	target := opening.Target()
	if target.RenderTargetDigest == "" || target.Scope.Address.AccountID != slot.Guard.Profile.AccountID ||
		"service_account:"+target.ControllerID != slot.Guard.Profile.SubjectID {
		return "", ErrObservationGuardDenied
	}
	ctx, cancel := context.WithDeadline(ctx, opening.Deadline())
	defer cancel()
	if !guardObservationContextLive(ctx) {
		return "", ownerhttp.ErrUnavailable
	}
	_, signed, err := slot.Signer.ClaimAndSign(ctx, slot.guardClaims, now, opening, input.Predecessors)
	if !guardObservationContextLive(ctx) {
		return "", ownerhttp.ErrUnavailable
	}
	if errors.Is(err, workloadobservation.ErrObservationReservation) || errors.Is(err, walauthority.ErrObservationInvalid) {
		return "", ErrObservationGuardDenied
	}
	if err != nil || signed == "" || len(signed) > observationOwnerResponseLimit {
		return "", ownerhttp.ErrUnavailable
	}
	return signed, nil
}
