// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

const (
	ProjectionMetadataClaimPath   = projectionMetadataLifecyclePrefix + "claim"
	ProjectionMetadataConfirmPath = projectionMetadataLifecyclePrefix + "confirm"
)

// ProjectionMetadataParticipants enrolls the metadata reads for one lifecycle
// slot. All three roles share the same signed graph and durable journal.
type ProjectionMetadataParticipants struct {
	Plan            ScopedMetadataSlot
	EffectProfile   ControllerProfile
	EffectPeerKey   [sha256.Size]byte
	Journal         workloadobservation.ProjectionMetadataJournal
	AuthorizeEffect ScopedObservationAuthorize
}

type projectionMetadataOwnerPeer struct {
	key     [sha256.Size]byte
	role    workloadobservation.ReceiptRole
	profile ControllerProfile // Empty for Plan, which has no OAuth bearer.
	slots   map[string]ProjectionMetadataLifecycleSlot
}

func (h *ProjectionMetadataLifecycleHandler) installProjectionMetadataParticipants(slot ProjectionMetadataLifecycleSlot,
	clients map[string]string) error {
	parts := slot.Participants
	if parts == nil || parts.Journal == nil || parts.AuthorizeEffect == nil || !parts.EffectProfile.Valid() ||
		parts.EffectProfile.SubjectID != slot.Profile.SubjectID || parts.EffectProfile.AccountID != slot.Profile.AccountID ||
		parts.EffectProfile.ClientID == slot.ClientID || parts.EffectProfile.ClientID == slot.Profile.ClientID ||
		parts.Plan.PeerURI == parts.Plan.OwnerURI {
		return errors.New("projection metadata requires separate Plan and Effect enrollments and a live Effect authorizer")
	}
	plan, ok := slot.Openings.ProjectionMetadataStepOwner(2)
	if !ok || plan.Identity != parts.Plan.OwnerURI {
		return errors.New("projection metadata Plan receipt owner differs from the installed graph")
	}
	for _, enrollment := range []struct {
		uri  string
		peer projectionMetadataOwnerPeer
	}{
		{slot.Profile.PeerURI, projectionMetadataOwnerPeer{key: slot.PeerKeySHA256, role: workloadobservation.ReceiptProjectionRole, profile: slot.Profile}},
		{parts.Plan.PeerURI, projectionMetadataOwnerPeer{key: parts.Plan.PeerKeySHA256, role: workloadobservation.ReceiptPlanRole}},
		{parts.EffectProfile.PeerURI, projectionMetadataOwnerPeer{key: parts.EffectPeerKey, role: workloadobservation.ReceiptEffectRole, profile: parts.EffectProfile}},
	} {
		uri, specified := enrollment.uri, enrollment.peer
		if !ownerhttp.ValidPeerURI(uri) || specified.key == ([sha256.Size]byte{}) {
			return errors.New("projection metadata owner requires an exact private peer URI and SPKI")
		}
		if _, lifecycle := h.peers[uri]; lifecycle && specified.role != workloadobservation.ReceiptProjectionRole {
			return errors.New("projection metadata owner overlaps a lifecycle peer")
		}
		if previous, exists := h.keys[specified.key]; exists && previous != uri {
			return errors.New("projection metadata owner key is shared by multiple peers")
		}
		if client := specified.profile.ClientID; client != "" {
			if previous, exists := clients[client]; exists && previous != uri {
				return errors.New("projection metadata OAuth client is shared by multiple peers")
			}
			clients[client] = uri
		}
		peer, installed := h.owners[uri]
		if !installed {
			peer = specified
			peer.slots = make(map[string]ProjectionMetadataLifecycleSlot)
		}
		if _, duplicate := peer.slots[slot.ID]; duplicate || peer.role != specified.role || peer.key != specified.key || peer.profile != specified.profile {
			return errors.New("ambiguous Projection metadata owner role, slot or peer")
		}
		peer.slots[slot.ID] = slot
		h.owners[uri], h.keys[specified.key] = peer, uri
	}
	return nil
}

func projectionMetadataOwnerPath(uri string) bool {
	return uri == ProjectionMetadataClaimPath || uri == ProjectionMetadataConfirmPath
}

func (h *ProjectionMetadataLifecycleHandler) serveProjectionMetadataOwner(w http.ResponseWriter, r *http.Request, requestID string) {
	started := time.Now()
	if r.ProtoMajor != 2 || r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, started) {
		observationFailure(w, http.StatusUnauthorized)
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	uri, valid := controllerPeer(leaf, started)
	peer, enrolled := h.owners[uri]
	if !valid || !enrolled || !ownerhttp.MatchesPeerURI(leaf, uri) || len(leaf.RawSubjectPublicKeyInfo) == 0 ||
		sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != peer.key {
		observationFailure(w, http.StatusUnauthorized)
		return
	}
	if r.RequestURI == ProjectionMetadataConfirmPath && peer.role != workloadobservation.ReceiptEffectRole {
		observationFailure(w, http.StatusForbidden)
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
	ctx, cancel := context.WithDeadline(access.WithTraceID(r.Context(), requestID), deadline)
	defer cancel()
	deadline, _ = ctx.Deadline()
	if err := http.NewResponseController(w).SetReadDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	if peer.role == workloadobservation.ReceiptPlanRole {
		if len(r.Header.Values("Authorization")) != 0 {
			observationFailure(w, http.StatusUnauthorized)
			return
		}
	} else {
		bearer := bearerToken(r.Header.Values("Authorization"))
		if bearer == "" || len(bearer) > maxObservationBearer {
			observationFailure(w, http.StatusUnauthorized)
			return
		}
		actor, err := h.verifier.VerifyController(ctx, leaf, bearer)
		if !projectionMetadataOwnerLive(ctx, r) || (err != nil && !errors.Is(err, access.ErrUnauthenticated)) {
			observationFailure(w, http.StatusServiceUnavailable)
			return
		}
		if err != nil || actor.SubjectID != peer.profile.SubjectID || actor.ClientID != peer.profile.ClientID ||
			actor.AccountID != peer.profile.AccountID || !actor.ExpiresAt.After(time.Now()) {
			observationFailure(w, http.StatusUnauthorized)
			return
		}
		var release context.CancelFunc
		ctx, release = context.WithDeadline(ctx, actor.ExpiresAt)
		defer release()
		ctx = service.WithAttempt(ctx, actor, requestID, "", privateSurface)
	}
	h.handleProjectionMetadataOwner(w, r, ctx, peer)
}

func (h *ProjectionMetadataLifecycleHandler) handleProjectionMetadataOwner(w http.ResponseWriter, r *http.Request,
	ctx context.Context, peer projectionMetadataOwnerPeer) {
	raw, ok := readScopedObservationPacket(w, r, ctx, observationOwnerRequestLimit)
	if !ok {
		return
	}
	var input ObservationClaimRequest
	var signedReservation string
	if r.RequestURI == ProjectionMetadataClaimPath {
		if !decodeObservationPacket(raw, &input) || !validProjectionMetadataPredecessor(input) {
			observationFailure(w, http.StatusBadRequest)
			return
		}
	} else {
		var confirm ObservationConfirmRequest
		if !decodeObservationPacket(raw, &confirm) || !validGuardObservationHandle(confirm.Reservation) {
			observationFailure(w, http.StatusBadRequest)
			return
		}
		input = ObservationClaimRequest{Slot: confirm.Slot, Opening: confirm.Opening, Step: confirm.Step, Selector: confirm.Selector}
		signedReservation = confirm.Reservation
	}
	if !jwsv1.ValidID(input.Slot) || !validObservationOwnerRequest(input.Opening, input.Step, input.Selector) {
		observationFailure(w, http.StatusBadRequest)
		return
	}
	slot, installed := peer.slots[input.Slot]
	if !installed {
		observationFailure(w, http.StatusForbidden)
		return
	}
	key, _ := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	owner, found := slot.Openings.ProjectionMetadataStepOwner(input.Step)
	if !found || owner.Role != peer.role || slot.Openings.UsesSigningKey(key) {
		observationFailure(w, http.StatusForbidden)
		return
	}
	if !projectionMetadataOwnerLive(ctx, r) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	now := time.Now()
	opening, err := slot.Openings.VerifyProjectionMetadata(now, input.Opening, owner, input.Step, input.Selector)
	if err != nil || opening.Target().ProfileID != slot.ProfileID || opening.Target().ProfileDigest != slot.ProfileDigest {
		observationFailure(w, http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithDeadline(ctx, opening.Deadline())
	defer cancel()
	if signedReservation != "" {
		h.confirmProjectionMetadataEffect(w, r, ctx, peer, slot, signedReservation, opening)
		return
	}
	_, signed, err := slot.Signer.ClaimAndSignProjectionMetadata(ctx, slot.Participants.Journal, now, opening, input.Predecessors)
	if err != nil {
		observationFailure(w, projectionMetadataLifecycleStatus(err))
		return
	}
	reply, err := json.Marshal(ObservationClaimReply{Reservation: signed})
	if err != nil || !validGuardObservationHandle(signed) || len(reply) > observationOwnerResponseLimit || !projectionMetadataOwnerLive(ctx, r) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(reply)
}

func (h *ProjectionMetadataLifecycleHandler) confirmProjectionMetadataEffect(w http.ResponseWriter, r *http.Request, ctx context.Context,
	peer projectionMetadataOwnerPeer, slot ProjectionMetadataLifecycleSlot, signed string,
	opening workloadobservation.VerifiedObservationOpening) {
	journal, authorize := slot.Participants.Journal, slot.Participants.AuthorizeEffect
	if err := slot.Openings.ConfirmProjectionMetadataEffect(ctx, journal, time.Now(), signed, opening); err != nil {
		observationFailure(w, projectionMetadataLifecycleStatus(err))
		return
	}
	if err := authorize(ctx, opening.Target()); err != nil {
		observationFailure(w, projectionMetadataLifecycleStatus(err))
		return
	}
	if err := h.profileVerifier.verifyScopedObservationProfile(ctx, r.TLS.PeerCertificates[0], peer.profile); err != nil {
		observationFailure(w, projectionMetadataLifecycleStatus(err))
		return
	}
	if !projectionMetadataOwnerLive(ctx, r) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	if err := slot.Openings.AcceptProjectionMetadataEffect(ctx, journal, time.Now(), signed, opening); err != nil {
		observationFailure(w, projectionMetadataLifecycleStatus(err))
		return
	}
	if !projectionMetadataOwnerLive(ctx, r) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func validProjectionMetadataPredecessor(input ObservationClaimRequest) bool {
	if input.Step == 1 {
		return len(input.Predecessors) == 0
	}
	return input.Step >= 2 && len(input.Predecessors) == 1 && validProjectionMetadataOutcome(input.Predecessors[0], input.Step-1)
}

func projectionMetadataOwnerLive(ctx context.Context, r *http.Request) bool {
	return guardObservationContextLive(ctx) && ownerhttp.PeerValidAt(*r.TLS, time.Now())
}
