// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package scopedprofile serves the Kubernetes identity step of a signed
// Deployment observation.
package scopedprofile

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

// IdentityReader confirms the two UID lifetimes for this signed opening.
type IdentityReader interface {
	Check(context.Context, kubeobserve.ProfileIdentityQuery) error
}

// ClaimClient uses the separately enrolled Profile mTLS credential to reserve
// its read and retrieve the coordinator's signed reservation.
type ClaimClient interface {
	Claim(context.Context, string, uint16, string, []workloadobservation.ObservationOutcome) (string, error)
}

type HandlerConfig struct {
	Key       workloadfence.Key
	Layout    workloadobservation.ProfileOpeningLayout
	OwnerURI  string
	CallerURI string
	Proofs    *workloadgrant.Verifier
	Openings  *workloadobservation.ObservationOpeningVerifier
	Identity  IdentityReader
	Claims    ClaimClient
	Signer    *workloadobservation.OwnerReceiptSigner
	Timeout   time.Duration
}

// HandlerVariant binds a Profile bracket to one exact caller URI and TLS SPKI.
type HandlerVariant struct {
	Layout          workloadobservation.ProfileOpeningLayout
	CallerURI       string
	CallerKeySHA256 [sha256.Size]byte
}

type handlerPeer struct {
	key     [sha256.Size]byte
	layouts []workloadobservation.ProfileOpeningLayout
}

type handler struct {
	config HandlerConfig
	scope  profileScope
	peers  map[string]handlerPeer
}

// NewHandler installs one Profile scope on a listener that requires and
// verifies client certificates.
func NewHandler(config HandlerConfig) (http.Handler, error) {
	return newHandler(config, []HandlerVariant{{Layout: config.Layout, CallerURI: config.CallerURI}}, false)
}

// NewMultiHandler installs disjoint Profile brackets using one reader and
// signer. The shared config's Layout and CallerURI are supplied by variants.
func NewMultiHandler(config HandlerConfig, variants []HandlerVariant) (http.Handler, error) {
	if config.Layout != (workloadobservation.ProfileOpeningLayout{}) || config.CallerURI != "" {
		return nil, ErrConfig
	}
	return newHandler(config, variants, true)
}

func newHandler(config HandlerConfig, variants []HandlerVariant, pinRequired bool) (http.Handler, error) {
	if len(variants) == 0 || len(variants) > workloadobservation.MaxObservationOwnerLayouts ||
		config.Identity == nil || config.Claims == nil || config.Timeout <= 0 || config.Timeout > vaultkv.MaxOperationTime {
		return nil, ErrConfig
	}
	owner := &handler{config: config, peers: make(map[string]handlerPeer)}
	steps := make(map[uint16]struct{})
	keys := make(map[[sha256.Size]byte]string)
	for _, variant := range variants {
		scope, err := newProfileScope(config.Key, variant.Layout, config.OwnerURI, config.Proofs, config.Openings)
		if err != nil || !ownerhttp.ValidPeerURI(variant.CallerURI) || variant.CallerURI == config.OwnerURI ||
			(pinRequired && variant.CallerKeySHA256 == [sha256.Size]byte{}) ||
			!config.Openings.MatchesReceiptSigner(variant.Layout.Profile, config.Signer) {
			return nil, ErrConfig
		}
		for _, step := range []uint16{variant.Layout.After, variant.Layout.Profile} {
			if _, exists := steps[step]; exists {
				return nil, ErrConfig
			}
			steps[step] = struct{}{}
		}
		peer, exists := owner.peers[variant.CallerURI]
		if exists && peer.key != variant.CallerKeySHA256 {
			return nil, ErrConfig
		}
		if uri, exists := keys[variant.CallerKeySHA256]; exists && uri != variant.CallerURI {
			return nil, ErrConfig
		}
		keys[variant.CallerKeySHA256] = variant.CallerURI
		peer.key = variant.CallerKeySHA256
		peer.layouts = append(peer.layouts, variant.Layout)
		owner.peers[variant.CallerURI], owner.scope = peer, scope
	}
	return owner, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL == nil || r.RequestURI != Path || r.URL.EscapedPath() != Path || r.URL.ForceQuery || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	now := time.Now()
	peer, ok := h.enrolledPeer(r, now)
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 ||
		len(r.Header.Values("Content-Encoding")) != 0 ||
		(len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8"))) {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	if r.Body == nil {
		http.Error(w, "invalid Profile request", http.StatusBadRequest)
		return
	}
	if r.ContentLength > maxRequestBytes {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	deadline := now.Add(h.config.Timeout)
	if expires := r.TLS.PeerCertificates[0].NotAfter; expires.Before(deadline) {
		deadline = expires
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	deadline, _ = ctx.Deadline()
	_ = http.NewResponseController(w).SetReadDeadline(deadline)
	bounded := http.MaxBytesReader(w, r.Body, maxRequestBytes)
	defer bounded.Close()
	raw, err := io.ReadAll(bounded)
	if ctx.Err() != nil {
		profileUnavailable(w)
		return
	}
	var overflow *http.MaxBytesError
	if errors.As(err, &overflow) {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	var packet request
	if err != nil || !jwsv1.DecodeCanonical(raw, &packet) || !packet.valid() {
		http.Error(w, "invalid Profile request", http.StatusBadRequest)
		return
	}
	verified, err := h.scope.verifyLayouts(time.Now(), packet, peer.layouts)
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	ctx, finish := context.WithDeadline(ctx, verified.openings.Profile.Deadline())
	defer finish()
	deadline, _ = ctx.Deadline()
	live := func(now time.Time) bool { return ctx.Err() == nil && now.Before(deadline) && h.authorized(r, now) }
	if !live(time.Now()) {
		profileUnavailable(w)
		return
	}
	reply, err := h.observe(ctx, packet, verified, live)
	if err != nil || !live(time.Now()) {
		profileUnavailable(w)
		return
	}
	body, err := encodePacket(reply)
	if err != nil || len(body) > maxResponseBytes || !live(time.Now()) {
		profileUnavailable(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (h *handler) authorized(r *http.Request, now time.Time) bool {
	_, ok := h.enrolledPeer(r, now)
	return ok
}

func (h *handler) enrolledPeer(r *http.Request, now time.Time) (handlerPeer, bool) {
	if r.TLS == nil || len(r.Header.Values("Authorization")) != 0 || !ownerhttp.PeerValidAt(*r.TLS, now) {
		return handlerPeer{}, false
	}
	leaf := r.TLS.PeerCertificates[0]
	if len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return handlerPeer{}, false
	}
	uri := leaf.URIs[0].String()
	peer, found := h.peers[uri]
	transportKey, _ := leaf.PublicKey.(ed25519.PublicKey)
	return peer, found && ownerhttp.MatchesPeerURI(leaf, uri) && !h.config.Openings.UsesSigningKey(transportKey) &&
		(peer.key == [sha256.Size]byte{} || (len(leaf.RawSubjectPublicKeyInfo) != 0 && sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == peer.key))
}

func profileUnavailable(w http.ResponseWriter) {
	http.Error(w, "Profile observation unavailable", http.StatusServiceUnavailable)
}

func (h *handler) observe(ctx context.Context, packet request, verified verifiedRead, live func(time.Time) bool) (response, error) {
	opening := verified.openings.Profile
	signed, err := h.config.Claims.Claim(ctx, packet.Openings.Profile, verified.layout.Profile,
		opening.SelectorDigest(), []workloadobservation.ObservationOutcome{packet.ClosingEffect})
	now := time.Now()
	if err != nil || !live(now) {
		return response{}, errEvidence
	}
	reserved, err := h.config.Openings.VerifyReservation(now, signed, opening)
	if err != nil || verified.openings.VerifyClaim(now, packet.ClosingEffect, reserved.Claim) != nil {
		return response{}, errEvidence
	}
	err = h.config.Identity.Check(ctx, verified.identity.query())
	measuredAt := time.Now().UTC()
	if (err != nil && !errors.Is(err, kubeobserve.ErrProfileIdentityMismatch)) || !live(measuredAt) ||
		measuredAt.Before(reserved.Claim.ClaimedAt) {
		return response{}, errEvidence
	}
	result := Result{Identity: verified.identity, MeasuredAt: measuredAt, Matches: err == nil}
	digest, err := result.Digest()
	if err != nil {
		return response{}, errEvidence
	}
	now = time.Now()
	if !live(now) {
		return response{}, errEvidence
	}
	receipt, err := h.config.Signer.Sign(now, workloadobservation.OwnerReceipt{
		Slot: reserved.Slot, ResultDigest: digest, MeasuredAt: result.MeasuredAt,
	})
	if err != nil {
		return response{}, errEvidence
	}
	return response{Version: packetVersion, Claim: reserved.Claim, Result: result, Receipt: receipt}, nil
}
