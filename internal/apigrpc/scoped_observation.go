// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

const (
	ObservationClaimPath   = "/internal/v1/workload-observation/claim"
	ObservationConfirmPath = "/internal/v1/workload-observation/confirm"
	maxObservationPacket   = 512 << 10
	maxObservationBearer   = 16 << 10
)

type ObservationClaimRequest struct {
	Slot         string                                   `json:"slot"`
	Opening      string                                   `json:"opening"`
	Step         uint16                                   `json:"step"`
	Selector     string                                   `json:"selector"`
	Predecessors []workloadobservation.ObservationOutcome `json:"predecessors,omitempty"`
}

type ObservationClaimReply struct {
	Reservation string `json:"reservation"`
}

type ObservationConfirmRequest struct {
	Slot        string `json:"slot"`
	Opening     string `json:"opening"`
	Step        uint16 `json:"step"`
	Selector    string `json:"selector"`
	Reservation string `json:"reservation"`
}

type ScopedObservationJournal interface {
	workloadobservation.ObservationClaimJournal
	workloadobservation.ObservationConfirmationJournal
}

// ScopedObservationSlot binds admission to one installed peer and observer
// role. The peer used for Kaname admission can differ from the receipt issuer.
type ScopedObservationSlot struct {
	ID           string
	Profile      ControllerProfile
	Owner        workloadobservation.ReceiptOwner
	Openings     *workloadobservation.ObservationOpeningVerifier
	Signer       *workloadobservation.ObservationOpeningSigner
	Journal      ScopedObservationJournal
	Guard        *ScopedGuardSlot
	Plan         *ScopedMetadataSlot
	ProfileClaim *ScopedMetadataSlot
	Projection   *ScopedProjectionSlot

	acceptance  workloadobservation.ObservationAcceptanceJournal
	guardClaims acceptedMetadataClaims
}

type ScopedObservationAuthorize func(context.Context, workloadobservation.ObservationTarget) error

type scopedObservationPeer struct {
	profile ControllerProfile
	slots   map[string]ScopedObservationSlot
}

type scopedObservationProfileVerifier interface {
	verifyScopedObservationProfile(context.Context, *x509.Certificate, ControllerProfile) error
}

// ScopedObservationHandler serves metadata reservations on the existing
// private mTLS listener. Its live target authorizer runs during the late
// check, under the exact request's private admission and one-use reservation.
type ScopedObservationHandler struct {
	verifier        ControllerVerifier
	profileVerifier scopedObservationProfileVerifier
	authorize       ScopedObservationAuthorize
	peers           map[string]scopedObservationPeer
	guards          map[string]scopedObservationPeer
	metadataPeers   map[string]map[string]scopedMetadataPeer
	metadataPins    map[[sha256.Size]byte]workloadobservation.ReceiptOwner
	projections     scopedProjectionPeers
	inflight        chan struct{}
}

func NewScopedObservationHandler(verifier ControllerVerifier, authorize ScopedObservationAuthorize, slots []ScopedObservationSlot) (*ScopedObservationHandler, error) {
	if verifier == nil || authorize == nil || len(slots) == 0 {
		return nil, errors.New("scoped observation requires a controller verifier, authorizer and installed slots")
	}
	peers := make(map[string]scopedObservationPeer)
	guards := make(map[string]scopedObservationPeer)
	projections := newScopedProjectionPeers()
	metadataPeers := map[string]map[string]scopedMetadataPeer{
		ObservationPlanClaimPath:    make(map[string]scopedMetadataPeer),
		ObservationProfileClaimPath: make(map[string]scopedMetadataPeer),
	}
	metadataPins := make(map[[sha256.Size]byte]workloadobservation.ReceiptOwner)
	metadataRoles := make(map[string]workloadobservation.ReceiptRole)
	metadataReceipts := make(map[workloadobservation.ReceiptOwner]ScopedMetadataSlot)
	profileVerifier, canRecheckProfile := verifier.(scopedObservationProfileVerifier)
	effectClients := make(map[string]struct{})
	receiptProfiles := make(map[string]ControllerProfile)
	for _, slot := range slots {
		if !jwsv1.ValidID(slot.ID) || !slot.Profile.Valid() || !ownerhttp.ValidPeerURI(slot.Profile.PeerURI) ||
			slot.Owner.Role != workloadobservation.ReceiptEffectRole || !ownerhttp.ValidPeerURI(slot.Owner.Identity) ||
			slot.Openings == nil || slot.Signer == nil || slot.Journal == nil {
			return nil, errors.New("invalid scoped Effect observation slot")
		}
		if profile, exists := receiptProfiles[slot.Owner.Identity]; exists && profile != slot.Profile {
			return nil, errors.New("scoped observation receipt owner uses multiple admission profiles")
		}
		receiptProfiles[slot.Owner.Identity] = slot.Profile
		effectClients[slot.Profile.ClientID] = struct{}{}
		if slot.Guard != nil {
			guard := *slot.Guard
			if !guard.Profile.Valid() || !ownerhttp.ValidPeerURI(guard.Profile.PeerURI) ||
				guard.Profile.AccountID != slot.Profile.AccountID || guard.Profile.SubjectID != slot.Profile.SubjectID ||
				guard.Begin == nil || guard.Seal == nil {
				return nil, errors.New("invalid scoped Guard observation slot")
			}
			acceptance, ok := slot.Journal.(workloadobservation.ObservationAcceptanceJournal)
			if !ok || !canRecheckProfile {
				return nil, errors.New("signed Guard observations require durable Effect acceptance and current profile verification")
			}
			if guard.PodStep != 0 {
				if _, ok := slot.Openings.PodClaimOwner(guard.PodStep); !ok {
					return nil, errors.New("scoped Guard Pod claim requires its exact installed Projection predecessor")
				}
				acceptedClaims, ok := slot.Journal.(metadataAcceptanceJournal)
				if !ok {
					return nil, errors.New("scoped Guard Pod claim requires durable Projection acceptance")
				}
				slot.guardClaims = acceptedMetadataClaims{ObservationClaimJournal: slot.Journal, acceptance: acceptedClaims}
			}
			slot.acceptance = acceptance
			slot.Guard = &guard
			if err := installScopedObservationPeer(guards, guard.Profile, slot); err != nil {
				return nil, err
			}
		}
		if err := installScopedObservationPeer(peers, slot.Profile, slot); err != nil {
			return nil, err
		}
		if slot.Projection != nil {
			if err := projections.install(slot); err != nil {
				return nil, err
			}
		}
		if slot.ProfileClaim != nil && slot.Plan == nil {
			return nil, errors.New("scoped Profile claim requires its installed Plan claimant")
		}
		for _, claim := range []struct {
			path string
			role workloadobservation.ReceiptRole
			slot *ScopedMetadataSlot
		}{
			{ObservationPlanClaimPath, workloadobservation.ReceiptPlanRole, slot.Plan},
			{ObservationProfileClaimPath, workloadobservation.ReceiptProfileRole, slot.ProfileClaim},
		} {
			if claim.slot == nil {
				continue
			}
			identity := *claim.slot
			if slot.Guard == nil || !ownerhttp.ValidPeerURI(identity.PeerURI) || !ownerhttp.ValidPeerURI(identity.OwnerURI) ||
				identity.PeerURI == identity.OwnerURI || identity.PeerKeySHA256 == ([sha256.Size]byte{}) {
				return nil, errors.New("invalid scoped metadata claim slot or missing signed Guard lifecycle")
			}
			peer := workloadobservation.ReceiptOwner{Role: claim.role, Identity: identity.PeerURI}
			owner := workloadobservation.ReceiptOwner{Role: claim.role, Identity: identity.OwnerURI}
			if previous, exists := metadataPins[identity.PeerKeySHA256]; exists && previous != peer {
				return nil, errors.New("scoped metadata claim peers require distinct TLS keys")
			}
			if previous, exists := metadataRoles[identity.PeerURI]; exists && previous != claim.role {
				return nil, errors.New("scoped metadata claim roles require distinct TLS peers")
			}
			if previous, exists := metadataReceipts[owner]; exists && previous != identity {
				return nil, errors.New("scoped metadata receipt owner uses multiple TLS identities")
			}
			metadataPins[identity.PeerKeySHA256] = peer
			metadataRoles[identity.PeerURI] = claim.role
			metadataReceipts[owner] = identity
			if err := installScopedMetadataPeer(metadataPeers[claim.path], identity, claim.role, slot); err != nil {
				return nil, err
			}
		}
	}
	for uri, guard := range guards {
		_, samePeer := peers[uri]
		_, sameClient := effectClients[guard.profile.ClientID]
		if samePeer || sameClient {
			return nil, errors.New("scoped Guard and Effect roles require separate mTLS peers and OAuth clients")
		}
	}
	for uri := range metadataRoles {
		if _, effect := peers[uri]; effect {
			return nil, errors.New("scoped metadata and Effect roles require separate mTLS peers")
		}
		if _, guard := guards[uri]; guard {
			return nil, errors.New("scoped metadata and Guard roles require separate mTLS peers")
		}
	}
	if err := projections.checkRoles(peers, guards, effectClients, metadataRoles, metadataPins); err != nil {
		return nil, err
	}
	return &ScopedObservationHandler{verifier: verifier, profileVerifier: profileVerifier, authorize: authorize,
		peers: peers, guards: guards, projections: projections, metadataPeers: metadataPeers, metadataPins: metadataPins,
		inflight: make(chan struct{}, 32)}, nil
}

func installScopedObservationPeer(peers map[string]scopedObservationPeer, profile ControllerProfile, slot ScopedObservationSlot) error {
	peer, exists := peers[profile.PeerURI]
	if !exists {
		peer = scopedObservationPeer{profile: profile, slots: make(map[string]ScopedObservationSlot)}
		peers[profile.PeerURI] = peer
	}
	if _, duplicate := peer.slots[slot.ID]; duplicate || peer.profile != profile {
		return errors.New("ambiguous scoped observation peer or slot")
	}
	peer.slots[slot.ID] = slot
	return nil
}

func (h *ScopedObservationHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestID := uuid.NewString()
	w.Header().Set("X-Request-Id", requestID)
	w.Header().Set("Cache-Control", "no-store")
	if !scopedObservationPath(r.RequestURI) {
		observationFailure(w, http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		observationFailure(w, http.StatusMethodNotAllowed)
		return
	}
	started := time.Now()
	if r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, started) {
		observationFailure(w, http.StatusUnauthorized)
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	if peers, ok := h.metadataPeers[r.RequestURI]; ok {
		h.serveMetadataClaim(w, r, leaf, started, peers)
		return
	}
	if h.metadataPeerKey(r.TLS) {
		observationFailure(w, http.StatusUnauthorized)
		return
	}
	peer, ok := controllerPeer(leaf, started)
	peers := h.peers
	switch {
	case projectionObservationPath(r.RequestURI):
		if r.ProtoMajor != 2 || !h.projections.admittedPeer(peer, leaf) {
			observationFailure(w, http.StatusUnauthorized)
			return
		}
		peers = h.projections.peers
	case h.projections.usesKey(leaf):
		observationFailure(w, http.StatusUnauthorized)
		return
	case guardObservationPath(r.RequestURI):
		peers = h.guards
	}
	installed, found := peers[peer]
	bearer := bearerToken(r.Header.Values("Authorization"))
	if !ok || !found || !ownerhttp.MatchesPeerURI(leaf, peer) || bearer == "" || len(bearer) > maxObservationBearer {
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
	ctx, cancel := context.WithDeadline(access.WithTraceID(r.Context(), requestID), started.Add(attemptBudget))
	defer cancel()
	actor, err := h.verifier.VerifyController(ctx, leaf, bearer)
	if ctx.Err() != nil || (err != nil && !errors.Is(err, access.ErrUnauthenticated)) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	if err != nil || actor.SubjectID != installed.profile.SubjectID || actor.ClientID != installed.profile.ClientID ||
		actor.AccountID != installed.profile.AccountID || !actor.ExpiresAt.After(time.Now()) {
		observationFailure(w, http.StatusUnauthorized)
		return
	}
	expires := actor.ExpiresAt
	if leaf.NotAfter.Before(expires) {
		expires = leaf.NotAfter
	}
	admitted, release := context.WithDeadline(ctx, expires)
	defer release()
	deadline, _ := admitted.Deadline()
	_ = http.NewResponseController(w).SetReadDeadline(deadline)
	attempt := service.WithAttempt(admitted, actor, requestID, "", privateSurface)
	h.serveObservation(w, r, attempt, installed, actor)
}

func (h *ScopedObservationHandler) metadataPeerKey(state *tls.ConnectionState) bool {
	if state == nil || len(state.PeerCertificates) == 0 {
		return false
	}
	_, found := h.metadataPins[sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)]
	return found
}

func (h *ScopedObservationHandler) serveObservation(w http.ResponseWriter, r *http.Request, ctx context.Context,
	peer scopedObservationPeer, actor access.Actor,
) {
	limit := int64(maxObservationPacket)
	if r.RequestURI == ObservationBeginPath {
		limit = maxObservationGuardBeginPacket
	}
	raw, ok := readScopedObservationPacket(w, r, ctx, limit)
	if !ok {
		return
	}
	if guardObservationPath(r.RequestURI) {
		h.serveGuardObservation(w, r, ctx, peer, actor, raw)
		return
	}
	if projectionObservationPath(r.RequestURI) {
		h.serveProjectionObservation(w, r, ctx, peer, actor, raw)
		return
	}

	h.serveEffectObservation(w, r, ctx, peer, actor, raw)
}

func readScopedObservationPacket(w http.ResponseWriter, r *http.Request, ctx context.Context, limit int64) ([]byte, bool) {
	types := r.Header.Values("Content-Type")
	if len(types) != 1 || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Idempotency-Key")) != 0 {
		observationFailure(w, http.StatusBadRequest)
		return nil, false
	}
	media, params, err := mime.ParseMediaType(types[0])
	charset, hasCharset := params["charset"]
	if err != nil || media != "application/json" || len(params) > 1 ||
		(len(params) == 1 && (!hasCharset || !strings.EqualFold(charset, "utf-8"))) {
		observationFailure(w, http.StatusUnsupportedMediaType)
		return nil, false
	}
	if r.ContentLength > limit {
		observationFailure(w, http.StatusRequestEntityTooLarge)
		return nil, false
	}
	body := http.MaxBytesReader(w, r.Body, limit)
	defer body.Close()
	raw, err := io.ReadAll(body)
	var overflow *http.MaxBytesError
	switch {
	case ctx.Err() != nil:
		observationFailure(w, http.StatusServiceUnavailable)
		return nil, false
	case errors.As(err, &overflow):
		observationFailure(w, http.StatusRequestEntityTooLarge)
		return nil, false
	case err != nil:
		observationFailure(w, http.StatusBadRequest)
		return nil, false
	}
	return raw, true
}

func (h *ScopedObservationHandler) serveEffectObservation(w http.ResponseWriter, r *http.Request, ctx context.Context,
	peer scopedObservationPeer, actor access.Actor, raw []byte,
) {
	var input ObservationClaimRequest
	var reservation string
	if r.RequestURI == ObservationClaimPath {
		if !decodeObservationPacket(raw, &input) || len(input.Predecessors) >= walauthority.MaxObservationSteps {
			observationFailure(w, http.StatusBadRequest)
			return
		}
	} else {
		var confirmation ObservationConfirmRequest
		if !decodeObservationPacket(raw, &confirmation) || confirmation.Reservation == "" {
			observationFailure(w, http.StatusBadRequest)
			return
		}
		input = ObservationClaimRequest{Slot: confirmation.Slot, Opening: confirmation.Opening,
			Step: confirmation.Step, Selector: confirmation.Selector}
		reservation = confirmation.Reservation
	}
	slot, found := peer.slots[input.Slot]
	if !found {
		observationFailure(w, http.StatusForbidden)
		return
	}
	now := time.Now()
	opening, err := slot.Openings.Verify(now, input.Opening, slot.Owner, input.Step, input.Selector)
	if err != nil {
		observationFailure(w, http.StatusForbidden)
		return
	}
	target := opening.Target()
	if target.Scope.Address.AccountID != actor.AccountID || "service_account:"+target.ControllerID != actor.SubjectID {
		observationFailure(w, http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithDeadline(ctx, opening.Deadline())
	defer cancel()
	var signed string
	if reservation == "" {
		_, signed, err = slot.Signer.ClaimAndSign(ctx, slot.Journal, now, opening, input.Predecessors)
	} else {
		err = slot.Openings.ConfirmReservation(ctx, slot.Journal, now, reservation, opening)
	}
	if err != nil || ctx.Err() != nil {
		code := http.StatusServiceUnavailable
		if ctx.Err() == nil && (errors.Is(err, workloadobservation.ErrObservationOpening) ||
			errors.Is(err, workloadobservation.ErrObservationReservation)) {
			code = http.StatusForbidden
		}
		observationFailure(w, code)
		return
	}
	// The frame carries metadata only. The Effect owner samples its physical
	// fence before rechecking live target permission, then rereads WAL before
	// releasing any signed result.
	if reservation != "" {
		err = h.authorize(ctx, target)
	}
	now = time.Now()
	if ctx.Err() != nil || !actor.ExpiresAt.After(now) || !ownerhttp.PeerValidAt(*r.TLS, now) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		switch status.Code(err) {
		case codes.NotFound, codes.PermissionDenied, codes.Unauthenticated, codes.FailedPrecondition:
			observationFailure(w, http.StatusForbidden)
		default:
			observationFailure(w, http.StatusServiceUnavailable)
		}
		return
	}
	if reservation != "" {
		if slot.acceptance != nil && !h.acceptEffectReservation(w, r, ctx, actor, slot, reservation, opening) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if signed == "" {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	reply, err := json.Marshal(ObservationClaimReply{Reservation: signed})
	if err != nil {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write(reply)
}

func (h *ScopedObservationHandler) acceptEffectReservation(w http.ResponseWriter, r *http.Request, ctx context.Context,
	actor access.Actor, slot ScopedObservationSlot, reservation string, opening workloadobservation.VerifiedObservationOpening,
) bool {
	if !guardObservationContextLive(ctx) {
		observationFailure(w, http.StatusServiceUnavailable)
		return false
	}
	err := h.profileVerifier.verifyScopedObservationProfile(ctx, r.TLS.PeerCertificates[0], slot.Profile)
	now := time.Now()
	if !guardObservationContextLive(ctx) || !actor.ExpiresAt.After(now) || !ownerhttp.PeerValidAt(*r.TLS, now) {
		observationFailure(w, http.StatusServiceUnavailable)
		return false
	}
	if err != nil {
		code := http.StatusServiceUnavailable
		if errors.Is(err, access.ErrUnauthenticated) {
			code = http.StatusForbidden
		}
		observationFailure(w, code)
		return false
	}
	// A successful reservation before IAM only spends one late check. The
	// signed lifecycle seals against this separate post-admission marker.
	err = slot.Openings.AcceptReservation(ctx, slot.acceptance, now, reservation, opening)
	now = time.Now()
	if err != nil || !guardObservationContextLive(ctx) || !actor.ExpiresAt.After(now) || !ownerhttp.PeerValidAt(*r.TLS, now) {
		observationFailure(w, http.StatusServiceUnavailable)
		return false
	}
	return true
}

func decodeObservationPacket[T any](raw []byte, input *T) bool {
	if json.Unmarshal(raw, input) != nil {
		return false
	}
	encoded, err := json.Marshal(input)
	return err == nil && bytes.Equal(encoded, raw)
}

func observationFailure(w http.ResponseWriter, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(struct {
		Status string `json:"status"`
	}{Status: http.StatusText(code)})
}
