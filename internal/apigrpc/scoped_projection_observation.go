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

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

const (
	ObservationProjectionClaimPath   = "/internal/v1/workload-observation/projection/claim"
	ObservationProjectionConfirmPath = "/internal/v1/workload-observation/projection/confirm"
)

// ScopedProjectionSlot installs the Projection role on a signed Guard slot.
// The Early projection follows the accepted Effect, and Late follows the
// exact Guard Pod claim. Both Projection ordinals require late acceptance.
type ScopedProjectionSlot struct {
	Profile              ControllerProfile
	OwnerURI             string
	PeerKeySHA256        [sha256.Size]byte
	Early, Late          uint16
	EarlyEffect, LatePod uint16
}

type scopedProjectionPeers struct {
	peers  map[string]scopedObservationPeer
	keys   map[string][sha256.Size]byte
	pins   map[[sha256.Size]byte]string
	owners map[string]ControllerProfile
}

func newScopedProjectionPeers() scopedProjectionPeers {
	return scopedProjectionPeers{peers: make(map[string]scopedObservationPeer), keys: make(map[string][sha256.Size]byte),
		pins: make(map[[sha256.Size]byte]string), owners: make(map[string]ControllerProfile)}
}

func (p scopedProjectionPeers) install(slot ScopedObservationSlot) error {
	profile := *slot.Projection
	if slot.Guard == nil || slot.Guard.PodStep == 0 || slot.Guard.PodStep != profile.LatePod ||
		profile.EarlyEffect == 0 || profile.EarlyEffect >= profile.Early || profile.Early >= profile.LatePod ||
		profile.LatePod >= profile.Late || !profile.Profile.Valid() || !ownerhttp.ValidPeerURI(profile.Profile.PeerURI) ||
		!ownerhttp.ValidPeerURI(profile.OwnerURI) || profile.OwnerURI == profile.Profile.PeerURI ||
		profile.Profile.AccountID != slot.Profile.AccountID || profile.Profile.SubjectID != slot.Profile.SubjectID ||
		profile.PeerKeySHA256 == ([sha256.Size]byte{}) || slot.acceptance == nil || slot.guardClaims.acceptance == nil {
		return errors.New("invalid scoped Projection enrollment or missing signed Guard Pod lifecycle")
	}
	owner := projectionReceiptOwner(profile.OwnerURI)
	effect, effectOK := slot.Openings.StepOwner(profile.EarlyEffect)
	early, earlyOK := slot.Openings.StepOwner(profile.Early)
	pod, podOK := slot.Openings.PodClaimOwner(profile.LatePod)
	late, lateOK := slot.Openings.StepOwner(profile.Late)
	if !effectOK || !earlyOK || !podOK || !lateOK || effect != slot.Owner || early != owner || late != owner ||
		effect.Identity == owner.Identity || pod.Identity == owner.Identity {
		return errors.New("scoped Projection requires exact Effect, Guard Pod and Projection graph roles")
	}
	for step := uint16(1); ; step++ {
		other, found := slot.Openings.StepOwner(step)
		if !found {
			break
		}
		if other.Role == workloadobservation.ReceiptProjectionRole && step != profile.Early && step != profile.Late {
			return errors.New("scoped Projection has an unconfigured graph step")
		}
	}
	uri, key := profile.Profile.PeerURI, profile.PeerKeySHA256
	priorURI, hasKey := p.pins[key]
	priorKey, hasURI := p.keys[uri]
	priorOwner, hasOwner := p.owners[profile.OwnerURI]
	if (hasKey && priorURI != uri) || (hasURI && priorKey != key) || (hasOwner && priorOwner != profile.Profile) {
		return errors.New("scoped Projection receipt owner or peer has conflicting TLS enrollment")
	}
	p.keys[uri], p.pins[key], p.owners[profile.OwnerURI] = key, uri, profile.Profile
	slot.Projection = &profile
	return installScopedObservationPeer(p.peers, profile.Profile, slot)
}

func (p scopedProjectionPeers) checkRoles(effects, guards map[string]scopedObservationPeer, effectClients map[string]struct{},
	metadataRoles map[string]workloadobservation.ReceiptRole, metadataPins map[[sha256.Size]byte]workloadobservation.ReceiptOwner,
) error {
	guardClients := make(map[string]bool, len(guards))
	for _, guard := range guards {
		guardClients[guard.profile.ClientID] = true
	}
	for uri, entry := range p.peers {
		_, effect := effects[uri]
		_, guard := guards[uri]
		_, effectClient := effectClients[entry.profile.ClientID]
		_, metadata := metadataRoles[uri]
		_, metadataKey := metadataPins[p.keys[uri]]
		if effect || guard || effectClient || guardClients[entry.profile.ClientID] || metadata || metadataKey {
			return errors.New("scoped Projection requires a separate private peer, TLS key and OAuth client")
		}
	}
	return nil
}

func (p scopedProjectionPeers) admittedPeer(uri string, leaf *x509.Certificate) bool {
	key, ok := p.keys[uri]
	return ok && len(leaf.RawSubjectPublicKeyInfo) != 0 && sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == key
}

func (p scopedProjectionPeers) usesKey(leaf *x509.Certificate) bool {
	_, found := p.pins[sha256.Sum256(leaf.RawSubjectPublicKeyInfo)]
	return found
}

func projectionObservationPath(path string) bool {
	return path == ObservationProjectionClaimPath || path == ObservationProjectionConfirmPath
}

func projectionReceiptOwner(identity string) workloadobservation.ReceiptOwner {
	return workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptProjectionRole, Identity: identity}
}

func (h *ScopedObservationHandler) serveProjectionObservation(w http.ResponseWriter, r *http.Request, ctx context.Context,
	peer scopedObservationPeer, actor access.Actor, raw []byte,
) {
	claiming := r.RequestURI == ObservationProjectionClaimPath
	var input ObservationClaimRequest
	var reservation string
	if claiming {
		if !decodeObservationPacket(raw, &input) || len(input.Predecessors) != 1 {
			observationFailure(w, http.StatusBadRequest)
			return
		}
	} else {
		var confirmation ObservationConfirmRequest
		if !decodeObservationPacket(raw, &confirmation) || confirmation.Reservation == "" ||
			len(confirmation.Reservation) > observationOwnerResponseLimit {
			observationFailure(w, http.StatusBadRequest)
			return
		}
		input = ObservationClaimRequest{Slot: confirmation.Slot, Opening: confirmation.Opening, Step: confirmation.Step, Selector: confirmation.Selector}
		reservation = confirmation.Reservation
	}
	if !jwsv1.ValidID(input.Slot) || !validObservationOwnerRequest(input.Opening, input.Step, input.Selector) {
		observationFailure(w, http.StatusBadRequest)
		return
	}
	slot := peer.slots[input.Slot]
	projection := slot.Projection
	key, _ := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if projection == nil || (input.Step != projection.Early && input.Step != projection.Late) || slot.Openings.UsesSigningKey(key) {
		observationFailure(w, http.StatusUnprocessableEntity)
		return
	}
	now := time.Now()
	opening, err := slot.Openings.Verify(now, input.Opening, projectionReceiptOwner(projection.OwnerURI), input.Step, input.Selector)
	if err != nil {
		observationFailure(w, http.StatusUnprocessableEntity)
		return
	}
	target := opening.Target()
	if target.Scope.Address.AccountID != actor.AccountID || "service_account:"+target.ControllerID != actor.SubjectID {
		observationFailure(w, http.StatusUnprocessableEntity)
		return
	}
	ctx, cancel := context.WithDeadline(ctx, opening.Deadline())
	defer cancel()
	if !projectionObservationLive(ctx, r, actor, time.Now()) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	var reply any
	if claiming {
		predecessor := projection.LatePod
		var journal workloadobservation.ObservationClaimJournal = slot.Journal
		if input.Step == projection.Early {
			predecessor, journal = projection.EarlyEffect, slot.guardClaims
		}
		if input.Predecessors[0].Claim.Step != predecessor || opening.VerifyPredecessors(now, input.Predecessors) != nil {
			observationFailure(w, http.StatusUnprocessableEntity)
			return
		}
		var signed string
		_, signed, err = slot.Signer.ClaimAndSign(ctx, journal, now, opening, input.Predecessors)
		if err == nil && signed == "" {
			err = workloadobservation.ErrObservationReservation
		}
		reply = ObservationClaimReply{Reservation: signed}
	} else {
		err = slot.Openings.ConfirmReservation(ctx, slot.Journal, now, reservation, opening)
		reply = observationProjectionConfirmReply{Confirmed: true}
	}
	if err != nil || !projectionObservationLive(ctx, r, actor, time.Now()) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}

	err = h.authorize(ctx, target)
	if !projectionObservationLive(ctx, r, actor, time.Now()) {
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
	err = h.profileVerifier.verifyScopedObservationProfile(ctx, r.TLS.PeerCertificates[0], projection.Profile)
	now = time.Now()
	if !projectionObservationLive(ctx, r, actor, now) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		code := http.StatusServiceUnavailable
		if errors.Is(err, access.ErrUnauthenticated) {
			code = http.StatusForbidden
		}
		observationFailure(w, code)
		return
	}
	if !claiming {
		err = slot.Openings.AcceptReservation(ctx, slot.acceptance, now, reservation, opening)
		if err != nil || !projectionObservationLive(ctx, r, actor, time.Now()) {
			observationFailure(w, http.StatusServiceUnavailable)
			return
		}
	}
	body, err := json.Marshal(reply)
	if err != nil || !projectionObservationLive(ctx, r, actor, time.Now()) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func projectionObservationLive(ctx context.Context, r *http.Request, actor access.Actor, now time.Time) bool {
	return guardObservationContextLive(ctx) && actor.ExpiresAt.After(now) && ownerhttp.PeerValidAt(*r.TLS, now)
}

type observationProjectionConfirmReply struct {
	Confirmed bool `json:"confirmed"`
}
