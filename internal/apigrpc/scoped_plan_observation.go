// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

const ObservationPlanClaimPath = "/internal/v1/workload-observation/plan/claim"

// ScopedPlanSlot enrolls a role-only private mTLS client for the installed Plan
// step. PeerKeySHA256 is the SHA-256 digest of the certificate's DER SPKI.
type ScopedPlanSlot struct {
	PeerURI, OwnerURI string
	PeerKeySHA256     [32]byte
}

type planAcceptanceJournal interface {
	ClaimAfterAcceptance(context.Context, walauthority.ObservationWindow, uint16, [32]byte,
		[]walauthority.ObservationClaim) (walauthority.ObservationClaim, error)
}

// acceptedPlanClaims retains the common signature and receipt verification
// while requiring the native post-IAM comparison when it reserves a Plan step.
type acceptedPlanClaims struct {
	workloadobservation.ObservationClaimJournal
	acceptance planAcceptanceJournal
}

func (j acceptedPlanClaims) Claim(ctx context.Context, window walauthority.ObservationWindow, step uint16, binding [32]byte,
	predecessors []walauthority.ObservationClaim,
) (walauthority.ObservationClaim, error) {
	return j.acceptance.ClaimAfterAcceptance(ctx, window, step, binding, predecessors)
}

type scopedPlanPeer struct {
	key   [32]byte
	slots map[string]scopedPlanClaimSlot
}

type scopedPlanClaimSlot struct {
	ScopedObservationSlot
	claims acceptedPlanClaims
}

func installScopedPlanPeer(peers map[string]scopedPlanPeer, identity ScopedPlanSlot, slot ScopedObservationSlot) error {
	acceptance, ok := slot.Journal.(planAcceptanceJournal)
	if !ok {
		return errors.New("scoped Plan Claim requires durable predecessor acceptance")
	}
	peer, found := peers[identity.PeerURI]
	if !found {
		peer = scopedPlanPeer{key: identity.PeerKeySHA256, slots: make(map[string]scopedPlanClaimSlot)}
		peers[identity.PeerURI] = peer
	}
	if _, duplicate := peer.slots[slot.ID]; duplicate || peer.key != identity.PeerKeySHA256 {
		return errors.New("ambiguous scoped Plan Claim peer or slot")
	}
	peer.slots[slot.ID] = scopedPlanClaimSlot{
		ScopedObservationSlot: slot,
		claims:                acceptedPlanClaims{ObservationClaimJournal: slot.Journal, acceptance: acceptance},
	}
	return nil
}

func validPlanClaim(input ObservationClaimRequest) bool {
	return jwsv1.ValidID(input.Slot) && validObservationOwnerRequest(input.Opening, input.Step, input.Selector) &&
		len(input.Predecessors) > 0 && len(input.Predecessors) < int(input.Step)
}

func (h *ScopedObservationHandler) servePlanClaim(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate, started time.Time) {
	uri, valid := controllerPeer(leaf, started)
	peer, found := h.plans[uri]
	if r.ProtoMajor != 2 || !valid || !found || !ownerhttp.MatchesPeerURI(leaf, uri) ||
		len(leaf.RawSubjectPublicKeyInfo) == 0 || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != peer.key ||
		len(r.Header.Values("Authorization")) != 0 {
		observationFailure(w, http.StatusUnauthorized)
		return
	}
	select {
	case h.inflight <- struct{}{}:
		defer func() { <-h.inflight }()
	default:
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	deadline := started.Add(attemptBudget)
	if leaf.NotAfter.Before(deadline) {
		deadline = leaf.NotAfter
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	deadline, _ = ctx.Deadline()
	_ = http.NewResponseController(w).SetReadDeadline(deadline)
	raw, ok := readScopedObservationPacket(w, r, ctx, maxObservationPacket)
	if !ok {
		return
	}
	var input ObservationClaimRequest
	if !decodeObservationPacket(raw, &input) || !validPlanClaim(input) {
		observationFailure(w, http.StatusBadRequest)
		return
	}
	slot, found := peer.slots[input.Slot]
	if !found {
		observationFailure(w, http.StatusForbidden)
		return
	}
	if key, ok := leaf.PublicKey.(ed25519.PublicKey); ok && slot.Openings.UsesSigningKey(key) {
		observationFailure(w, http.StatusForbidden)
		return
	}
	now := time.Now()
	if !guardObservationContextLive(ctx) || !ownerhttp.PeerValidAt(*r.TLS, now) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptPlanRole, Identity: slot.Plan.OwnerURI}
	opening, err := slot.Openings.Verify(now, input.Opening, owner, input.Step, input.Selector)
	if err != nil {
		observationFailure(w, http.StatusForbidden)
		return
	}
	ctx, bound := context.WithDeadline(ctx, opening.Deadline())
	defer bound()
	_, signed, err := slot.Signer.ClaimAndSign(ctx, slot.claims, now, opening, input.Predecessors)
	if !guardObservationContextLive(ctx) || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	if err != nil || signed == "" {
		code := http.StatusServiceUnavailable
		if errors.Is(err, walauthority.ErrObservationInvalid) || errors.Is(err, workloadobservation.ErrObservationReservation) {
			code = http.StatusForbidden
		}
		observationFailure(w, code)
		return
	}
	reply, err := json.Marshal(ObservationClaimReply{Reservation: signed})
	if err != nil || len(reply) > observationOwnerResponseLimit || !guardObservationContextLive(ctx) ||
		!ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(reply)
}
