// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

const (
	projectionMetadataLifecyclePrefix = "/internal/v1/workload-observation/projection-metadata/"
	ProjectionMetadataBeginPath       = projectionMetadataLifecyclePrefix + "begin"
	ProjectionMetadataAdvancePath     = projectionMetadataLifecyclePrefix + "advance"
	ProjectionMetadataSealPath        = projectionMetadataLifecyclePrefix + "seal"

	projectionMetadataAbsent      = "missing_or_mismatch"
	projectionMetadataSteps       = 7
	maxProjectionMetadataOpenings = (projectionMetadataSteps+1)*(observationOwnerResponseLimit+8) + 64
)

type ProjectionMetadataLifecycleRequest struct {
	Version   int                                         `json:"version"`
	Slot      string                                      `json:"slot"`
	RequestID string                                      `json:"requestId"`
	Query     workloadobservation.ProjectionMetadataQuery `json:"query"`
}

type ProjectionMetadataBeginRequest struct {
	ProjectionMetadataLifecycleRequest
	Deadline time.Time `json:"deadline"`
}

type projectionMetadataAbsentReply struct {
	Version       int    `json:"version"`
	Status        string `json:"status"`
	RequestDigest string `json:"requestDigest"`
}

type ProjectionMetadataAdvanceRequest struct {
	ProjectionMetadataLifecycleRequest
	Opening     string                                           `json:"opening"`
	Selector    string                                           `json:"selector"`
	Reservation string                                           `json:"reservation"`
	Applied     workloadobservation.ProjectionMetadataAppliedACL `json:"applied"`
	Outcome     workloadobservation.ObservationOutcome           `json:"outcome"`
}

type ProjectionMetadataSealRequest struct {
	ProjectionMetadataLifecycleRequest
	CloseHandle string                                           `json:"closeHandle"`
	Applied     workloadobservation.ProjectionMetadataAppliedACL `json:"applied"`
	Outcomes    []workloadobservation.ObservationOutcome         `json:"outcomes"`
}

type projectionMetadataLifecycleCoordinator interface {
	BeginSigned(context.Context, workloadobservation.ProjectionMetadataRequest, *workloadobservation.ObservationOpeningSigner, func(context.Context) error) (workloadobservation.ProjectionMetadataOpenings, error)
	AdvanceAcrossACL(context.Context, string, string, string, string, workloadobservation.ObservationOutcome, *workloadobservation.ObservationOpeningVerifier, func(context.Context) error) error
	SealSigned(context.Context, string, string, *workloadobservation.ObservationOpeningVerifier, []workloadobservation.ObservationOutcome, func(context.Context) error) error
}

var _ projectionMetadataLifecycleCoordinator = (*workloadobservation.ProjectionMetadataCoordinator)(nil)

// ProjectionMetadataLifecycleSlot enrolls a single allowed Deployment under
// the Projection owner's private OAuth profile and certificate SPKI.
type ProjectionMetadataLifecycleSlot struct {
	ID, InstallationID              string
	Profile                         ControllerProfile
	PeerKeySHA256                   [sha256.Size]byte
	Target                          workloadobservation.ObservationOpeningScopePin
	ProfileID, ProfileDigest        string
	NamespaceUID, ServiceAccountUID string
	Vault                           vaultkv.Endpoint
	VaultAudience                   string
	ServiceAccountID, ClientID      string
	Signer                          *workloadobservation.ObservationOpeningSigner
	Openings                        *workloadobservation.ObservationOpeningVerifier
	Coordinator                     projectionMetadataLifecycleCoordinator
	Participants                    *ProjectionMetadataParticipants
}

type projectionMetadataLifecyclePeer struct {
	profile ControllerProfile
	key     [sha256.Size]byte
	slots   map[string]ProjectionMetadataLifecycleSlot
}

type ProjectionMetadataLifecycleHandler struct {
	verifier        ControllerVerifier
	profileVerifier scopedObservationProfileVerifier
	peers           map[string]projectionMetadataLifecyclePeer
	keys            map[[sha256.Size]byte]string
	owners          map[string]projectionMetadataOwnerPeer
	inflight        chan struct{}
}

func NewProjectionMetadataLifecycleHandler(verifier ControllerVerifier, slots []ProjectionMetadataLifecycleSlot) (*ProjectionMetadataLifecycleHandler, error) {
	profileVerifier, canRecheck := verifier.(scopedObservationProfileVerifier)
	if !canRecheck || len(slots) == 0 {
		return nil, errors.New("projection metadata lifecycle requires a controller verifier and installed slots")
	}
	h := &ProjectionMetadataLifecycleHandler{
		verifier: verifier, profileVerifier: profileVerifier, peers: make(map[string]projectionMetadataLifecyclePeer), owners: make(map[string]projectionMetadataOwnerPeer),
		keys: make(map[[sha256.Size]byte]string), inflight: make(chan struct{}, maxConcurrentReports),
	}
	clients := make(map[string]string)
	// Claim and Confirm carry signed openings instead of the full query. The
	// signed target and profile must select a single enrollment.
	type signedScope struct {
		installation, profileID, profileDigest string
		target                                 workloadobservation.ObservationOpeningScopePin
	}
	domains := make(map[signedScope]struct{}, len(slots))
	for _, slot := range slots {
		uri, key := slot.Profile.PeerURI, slot.PeerKeySHA256
		if !slot.valid() {
			return nil, errors.New("invalid projection metadata lifecycle slot")
		}
		domain := signedScope{slot.InstallationID, slot.ProfileID, slot.ProfileDigest, slot.Target}
		if _, duplicate := domains[domain]; duplicate {
			return nil, errors.New("Projection metadata requires an unambiguous signed target and profile")
		}
		domains[domain] = struct{}{}
		peer, installed := h.peers[uri]
		if !installed {
			peer = projectionMetadataLifecyclePeer{profile: slot.Profile, key: key, slots: make(map[string]ProjectionMetadataLifecycleSlot)}
		}
		priorURI, hasKey := h.keys[key]
		priorClient, hasClient := clients[slot.Profile.ClientID]
		if _, duplicate := peer.slots[slot.ID]; duplicate || peer.profile != slot.Profile || peer.key != key ||
			(hasKey && priorURI != uri) || (hasClient && priorClient != uri) {
			return nil, errors.New("ambiguous projection metadata peer, OAuth client or slot")
		}
		peer.slots[slot.ID] = slot
		h.peers[uri], h.keys[key], clients[slot.Profile.ClientID] = peer, uri, uri
	}
	for _, slot := range slots {
		if slot.Participants != nil {
			if err := h.installProjectionMetadataParticipants(slot, clients); err != nil {
				return nil, err
			}
		}
	}
	return h, nil
}

func (s ProjectionMetadataLifecycleSlot) valid() bool {
	return jwsv1.ValidID(s.ID) && jwsv1.ValidID(s.InstallationID) &&
		s.Profile.Valid() && ownerhttp.ValidPeerURI(s.Profile.PeerURI) && s.PeerKeySHA256 != ([sha256.Size]byte{}) &&
		s.Profile.AccountID == s.Target.Address.AccountID && s.Profile.SubjectID == "service_account:"+s.Target.ControllerID &&
		jwsv1.ValidID(s.ProfileID) && workloaddelivery.ValidMaterialDigest(s.ProfileDigest) &&
		jwsv1.ValidJTI(s.NamespaceUID) && jwsv1.ValidJTI(s.ServiceAccountUID) && s.Vault.AuthMode == vaultkv.AuthProtectedOAuth &&
		s.Vault.Validate() == nil && workloaddelivery.ValidSubjectTokenAudience(s.VaultAudience) &&
		jwsv1.ValidID(s.ServiceAccountID) && jwsv1.ValidID(s.ClientID) && s.ClientID != s.Profile.ClientID &&
		s.Openings.MatchesProjectionMetadataLifecycle(s.Signer, s.InstallationID, s.Target) && s.Coordinator != nil
}

func (s ProjectionMetadataLifecycleSlot) accepts(q workloadobservation.ProjectionMetadataQuery, scope statusevidence.Scope) bool {
	request := q.Scope
	return scope.Address == s.Target.Address && request.InstallationID == s.InstallationID &&
		request.ClusterID == s.Target.ClusterID && request.ComponentID == s.Target.ComponentID &&
		request.NamespaceUID == s.NamespaceUID && request.ServiceAccountUID == s.ServiceAccountUID &&
		request.ProfileID == s.ProfileID && request.ProfileDigest == s.ProfileDigest &&
		q.FenceTargetID == s.Target.WorkloadTargetID && vaultkv.Endpoint(q.Vault) == s.Vault && q.VaultAudience == s.VaultAudience &&
		q.ServiceAccountID == s.ServiceAccountID && q.ClientID == s.ClientID
}

// ReservesPeer identifies credentials reserved for the lifecycle at the
// enclosing router, even when only the enrolled URI or SPKI matches.
func (h *ProjectionMetadataLifecycleHandler) ReservesPeer(state *tls.ConnectionState) bool {
	if h == nil || state == nil || len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return false
	}
	leaf := state.PeerCertificates[0]
	for _, uri := range leaf.URIs {
		if uri != nil {
			if _, found := h.peers[uri.String()]; found {
				return true
			}
			if _, found := h.owners[uri.String()]; found {
				return true
			}
		}
	}
	_, found := h.keys[sha256.Sum256(leaf.RawSubjectPublicKeyInfo)]
	return found
}

// reservesProjectionMetadataLifecyclePath lets the enclosing router keep the
// whole namespace closed, including alternate encodings and uninstalled slots.
func reservesProjectionMetadataLifecyclePath(r *http.Request) bool {
	base := strings.TrimSuffix(projectionMetadataLifecyclePrefix, "/")
	cleaned := path.Clean(r.URL.Path)
	return strings.HasPrefix(r.RequestURI, projectionMetadataLifecyclePrefix) ||
		strings.HasPrefix(r.URL.Path, projectionMetadataLifecyclePrefix) ||
		cleaned == base || strings.HasPrefix(cleaned, projectionMetadataLifecyclePrefix)
}

func projectionMetadataLifecyclePath(path string) bool {
	return path == ProjectionMetadataBeginPath || path == ProjectionMetadataAdvancePath || path == ProjectionMetadataSealPath ||
		projectionMetadataOwnerPath(path)
}

func (h *ProjectionMetadataLifecycleHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestID := uuid.NewString()
	w.Header().Set("X-Request-Id", requestID)
	w.Header().Set("Cache-Control", "no-store")
	if !projectionMetadataLifecyclePath(r.RequestURI) || r.URL.Path != r.RequestURI || r.URL.RawPath != "" ||
		r.URL.RawQuery != "" || r.URL.ForceQuery {
		observationFailure(w, http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		observationFailure(w, http.StatusMethodNotAllowed)
		return
	}
	if projectionMetadataOwnerPath(r.RequestURI) {
		h.serveProjectionMetadataOwner(w, r, requestID)
		return
	}
	started := time.Now()
	if r.ProtoMajor != 2 || r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, started) {
		observationFailure(w, http.StatusUnauthorized)
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	uri, valid := controllerPeer(leaf, started)
	peer, enrolled := h.peers[uri]
	bearer := bearerToken(r.Header.Values("Authorization"))
	if !valid || !enrolled || !ownerhttp.MatchesPeerURI(leaf, uri) || len(leaf.RawSubjectPublicKeyInfo) == 0 ||
		sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != peer.key || bearer == "" || len(bearer) > maxObservationBearer {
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
	ctx, cancel := context.WithDeadline(access.WithTraceID(r.Context(), requestID), deadline)
	defer cancel()
	deadline, _ = ctx.Deadline()
	if err := http.NewResponseController(w).SetReadDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	limit := int64(maxObservationPacket)
	if r.RequestURI == ProjectionMetadataBeginPath {
		limit = workloadobservation.MaxProjectionMetadataRequestBytes
	}
	raw, ok := readScopedObservationPacket(w, r, ctx, limit)
	if !ok {
		return
	}
	actor, err := h.verifier.VerifyController(ctx, leaf, bearer)
	now := time.Now()
	if !guardObservationContextLive(ctx) || (err != nil && !errors.Is(err, access.ErrUnauthenticated)) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	if err != nil || actor.SubjectID != peer.profile.SubjectID || actor.ClientID != peer.profile.ClientID ||
		actor.AccountID != peer.profile.AccountID || !actor.ExpiresAt.After(now) || !ownerhttp.PeerValidAt(*r.TLS, now) {
		observationFailure(w, http.StatusUnauthorized)
		return
	}
	ctx, release := context.WithDeadline(ctx, actor.ExpiresAt)
	defer release()
	ctx = service.WithAttempt(ctx, actor, requestID, "", privateSurface)
	h.servePhase(w, r, ctx, peer, actor, raw)
}

func (h *ProjectionMetadataLifecycleHandler) servePhase(w http.ResponseWriter, r *http.Request, ctx context.Context,
	peer projectionMetadataLifecyclePeer, actor access.Actor, raw []byte,
) {
	var request ProjectionMetadataLifecycleRequest
	var begin ProjectionMetadataBeginRequest
	var advance ProjectionMetadataAdvanceRequest
	var seal ProjectionMetadataSealRequest
	switch r.RequestURI {
	case ProjectionMetadataBeginPath:
		if !decodeObservationPacket(raw, &begin) || begin.Deadline.Location() != time.UTC ||
			begin.Deadline.IsZero() || !begin.Deadline.Equal(begin.Deadline.Truncate(time.Millisecond)) {
			observationFailure(w, http.StatusBadRequest)
			return
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, begin.Deadline)
		defer cancel()
		request = begin.ProjectionMetadataLifecycleRequest
	case ProjectionMetadataAdvancePath:
		if !decodeObservationPacket(raw, &advance) ||
			!validObservationOwnerRequest(advance.Opening, workloadobservation.ProjectionMetadataTransitionStep, advance.Selector) ||
			!validGuardObservationHandle(advance.Reservation) ||
			!validProjectionMetadataOutcome(advance.Outcome, workloadobservation.ProjectionMetadataTransitionStep) {
			observationFailure(w, http.StatusBadRequest)
			return
		}
		request = advance.ProjectionMetadataLifecycleRequest
	case ProjectionMetadataSealPath:
		if !decodeObservationPacket(raw, &seal) || !validGuardObservationHandle(seal.CloseHandle) ||
			len(seal.Outcomes) != projectionMetadataSteps {
			observationFailure(w, http.StatusBadRequest)
			return
		}
		for i, outcome := range seal.Outcomes {
			if !validProjectionMetadataOutcome(outcome, uint16(i+1)) {
				observationFailure(w, http.StatusBadRequest)
				return
			}
		}
		request = seal.ProjectionMetadataLifecycleRequest
	}
	scope, valid := request.Query.TargetScope()
	if request.Version != workloadobservation.ProjectionMetadataLifecycleVersion || !jwsv1.ValidID(request.Slot) ||
		!jwsv1.ValidJTI(request.RequestID) || !valid {
		observationFailure(w, http.StatusBadRequest)
		return
	}
	slot, targeted := peer.slots[request.Slot]
	transportKey, _ := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !targeted || !slot.accepts(request.Query, scope) || slot.Openings.UsesSigningKey(transportKey) {
		observationFailure(w, http.StatusForbidden)
		return
	}
	requestDigest, err := workloadobservation.ProjectionMetadataRequestDigest(workloadobservation.ProjectionMetadataIdentity{
		PeerURI: peer.profile.PeerURI, PeerKeySHA256: peer.key,
		SubjectID: actor.SubjectID, ClientID: actor.ClientID, AccountID: actor.AccountID,
	}, request.Slot, request.RequestID, request.Query)
	if err != nil {
		observationFailure(w, http.StatusBadRequest)
		return
	}
	switch r.RequestURI {
	case ProjectionMetadataAdvancePath:
		if !matchesProjectionMetadataApplied(requestDigest, advance.Applied, advance.Outcome) {
			observationFailure(w, http.StatusForbidden)
			return
		}
	case ProjectionMetadataSealPath:
		if !matchesProjectionMetadataApplied(requestDigest, seal.Applied, seal.Outcomes[workloadobservation.ProjectionMetadataTransitionStep-1]) {
			observationFailure(w, http.StatusForbidden)
			return
		}
	}
	if !projectionObservationLive(ctx, r, actor, time.Now()) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	// The coordinator checks live target access within the charged anchors
	// and after the winning seal CAS, where a replay cannot spend another check.
	recheck := func(ctx context.Context) error {
		if err := h.profileVerifier.verifyScopedObservationProfile(ctx, r.TLS.PeerCertificates[0], peer.profile); err != nil {
			return err
		}
		if !projectionObservationLive(ctx, r, actor, time.Now()) {
			return walauthority.ErrObservationUnavailable
		}
		return nil
	}
	var reply workloadobservation.ProjectionMetadataOpenings
	switch r.RequestURI {
	case ProjectionMetadataBeginPath:
		deadline, _ := ctx.Deadline()
		reply, err = slot.Coordinator.BeginSigned(ctx, workloadobservation.ProjectionMetadataRequest{
			Digest: requestDigest, Query: request.Query, Deadline: deadline.UTC().Truncate(time.Millisecond),
		}, slot.Signer, recheck)
	case ProjectionMetadataAdvancePath:
		err = slot.Coordinator.AdvanceAcrossACL(ctx, requestDigest, advance.Opening, advance.Reservation, advance.Selector, advance.Outcome, slot.Openings, recheck)
	case ProjectionMetadataSealPath:
		err = slot.Coordinator.SealSigned(ctx, requestDigest, seal.CloseHandle, slot.Openings, seal.Outcomes, recheck)
	}
	if !projectionObservationLive(ctx, r, actor, time.Now()) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	if r.RequestURI == ProjectionMetadataBeginPath && err == workloadobservation.ErrProjectionMetadataAbsent {
		writeProjectionMetadataBeginReply(w, r, ctx, actor, projectionMetadataAbsentReply{
			Version: workloadobservation.ProjectionMetadataLifecycleVersion, Status: projectionMetadataAbsent, RequestDigest: requestDigest,
		})
		return
	}
	if err != nil {
		observationFailure(w, projectionMetadataLifecycleStatus(err))
		return
	}
	if r.RequestURI != ProjectionMetadataBeginPath {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !validProjectionMetadataOpenings(reply) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	writeProjectionMetadataBeginReply(w, r, ctx, actor, reply)
}

func writeProjectionMetadataBeginReply(w http.ResponseWriter, r *http.Request, ctx context.Context, actor access.Actor, reply any) {
	body, err := json.Marshal(reply)
	if err != nil || len(body) > maxProjectionMetadataOpenings || !projectionObservationLive(ctx, r, actor, time.Now()) {
		observationFailure(w, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func validProjectionMetadataOutcome(outcome workloadobservation.ObservationOutcome, step uint16) bool {
	return outcome.Claim.Step == step && jwsv1.ValidJTI(outcome.Claim.Nonce.String()) && outcome.Claim.Binding != ([sha256.Size]byte{}) &&
		!outcome.Claim.ClaimedAt.IsZero() && !outcome.MeasuredAt.Before(outcome.Claim.ClaimedAt) &&
		workloaddelivery.ValidMaterialDigest(outcome.ResultDigest) && validGuardObservationHandle(outcome.Receipt)
}

func matchesProjectionMetadataApplied(requestDigest string, applied workloadobservation.ProjectionMetadataAppliedACL,
	outcome workloadobservation.ObservationOutcome,
) bool {
	resultDigest, err := applied.ResultDigest(requestDigest)
	return err == nil && resultDigest == outcome.ResultDigest
}

func validProjectionMetadataOpenings(reply workloadobservation.ProjectionMetadataOpenings) bool {
	if len(reply.Openings) != projectionMetadataSteps || !validGuardObservationHandle(reply.CloseHandle) {
		return false
	}
	for _, opening := range reply.Openings {
		if !validGuardObservationHandle(opening) {
			return false
		}
	}
	return true
}

func projectionMetadataLifecycleStatus(err error) int {
	switch {
	case errors.Is(err, walauthority.ErrObservationConflict):
		return http.StatusConflict
	case errors.Is(err, access.ErrUnauthenticated), errors.Is(err, walauthority.ErrObservationInvalid),
		errors.Is(err, workloadobservation.ErrObservationOpening), errors.Is(err, workloadobservation.ErrObservationReservation):
		return http.StatusForbidden
	}
	switch status.Code(err) {
	case codes.Unauthenticated, codes.PermissionDenied, codes.NotFound, codes.FailedPrecondition:
		return http.StatusForbidden
	case codes.ResourceExhausted:
		return http.StatusTooManyRequests
	default:
		return http.StatusServiceUnavailable
	}
}
