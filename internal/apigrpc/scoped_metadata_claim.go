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

const (
	ObservationPlanClaimPath    = "/internal/v1/workload-observation/plan/claim"
	ObservationProfileClaimPath = "/internal/v1/workload-observation/profile/claim"
)

// ScopedMetadataSlot enrolls a role-only private mTLS peer for an installed
// metadata step. PeerKeySHA256 covers the certificate's DER SPKI.
type ScopedMetadataSlot struct {
	PeerURI, OwnerURI string
	PeerKeySHA256     [32]byte
}

type metadataAcceptanceJournal interface {
	ClaimAfterAcceptance(context.Context, walauthority.ObservationWindow, uint16, [32]byte,
		[]walauthority.ObservationClaim) (walauthority.ObservationClaim, error)
}

// acceptedMetadataClaims requires native post-IAM acceptance of the Effect
// predecessor in the same transaction that reserves the metadata step.
type acceptedMetadataClaims struct {
	workloadobservation.ObservationClaimJournal
	acceptance metadataAcceptanceJournal
}

func (j acceptedMetadataClaims) Claim(ctx context.Context, window walauthority.ObservationWindow, step uint16, binding [32]byte,
	predecessors []walauthority.ObservationClaim,
) (walauthority.ObservationClaim, error) {
	return j.acceptance.ClaimAfterAcceptance(ctx, window, step, binding, predecessors)
}

type scopedMetadataPeer struct {
	key   [32]byte
	slots map[string]scopedMetadataClaimSlot
}

type scopedMetadataClaimSlot struct {
	ScopedObservationSlot
	owner  workloadobservation.ReceiptOwner
	claims acceptedMetadataClaims
}

func installScopedMetadataPeer(peers map[string]scopedMetadataPeer, identity ScopedMetadataSlot, role workloadobservation.ReceiptRole,
	slot ScopedObservationSlot,
) error {
	acceptance, ok := slot.Journal.(metadataAcceptanceJournal)
	if !ok {
		return errors.New("scoped metadata claim requires durable predecessor acceptance")
	}
	peer, found := peers[identity.PeerURI]
	if !found {
		peer = scopedMetadataPeer{key: identity.PeerKeySHA256, slots: make(map[string]scopedMetadataClaimSlot)}
		peers[identity.PeerURI] = peer
	}
	if _, duplicate := peer.slots[slot.ID]; duplicate || peer.key != identity.PeerKeySHA256 {
		return errors.New("ambiguous scoped metadata claim peer or slot")
	}
	peer.slots[slot.ID] = scopedMetadataClaimSlot{
		ScopedObservationSlot: slot,
		owner:                 workloadobservation.ReceiptOwner{Role: role, Identity: identity.OwnerURI},
		claims:                acceptedMetadataClaims{ObservationClaimJournal: slot.Journal, acceptance: acceptance},
	}
	return nil
}

func validMetadataClaim(input ObservationClaimRequest) bool {
	return jwsv1.ValidID(input.Slot) && validObservationOwnerRequest(input.Opening, input.Step, input.Selector) &&
		len(input.Predecessors) > 0 && len(input.Predecessors) < int(input.Step)
}

func (h *ScopedObservationHandler) serveMetadataClaim(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate, started time.Time,
	peers map[string]scopedMetadataPeer,
) {
	uri, valid := controllerPeer(leaf, started)
	peer, found := peers[uri]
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
	if !decodeObservationPacket(raw, &input) || !validMetadataClaim(input) {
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
	opening, err := slot.Openings.Verify(now, input.Opening, slot.owner, input.Step, input.Selector)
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
