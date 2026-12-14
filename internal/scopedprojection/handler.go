// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedprojection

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
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

// ClaimClient uses the independently enrolled Projection credential to claim
// the exact step. It does not use the inbound Guard's credential.
type ClaimClient interface {
	Claim(context.Context, string, uint16, string, []workloadobservation.ObservationOutcome) (string, error)
}

type HandlerConfig struct {
	Scope         ScopeConfig
	CallerURI     string
	CallerSPKI    [sha256.Size]byte
	Native        vaultprojection.ScopedWorkloadConfig
	Before, After PhaseClients
	Claims        ClaimClient
	Signer        *workloadobservation.OwnerReceiptSigner
	Timeout       time.Duration
}

type handler struct {
	scope      scope
	caller     string
	callerSPKI [sha256.Size]byte
	reader     *vaultprojection.ScopedWorkloadReader
	claims     ClaimClient
	signer     *workloadobservation.OwnerReceiptSigner
	timeout    time.Duration
	inflight   chan struct{}
	later      *handler
}

// NewHandler installs one Projection role and creates its native reader using
// a factory of installed owner clients. Requests cannot replace the witnesses
// or introduce a callback to the native reader.
func NewHandler(config HandlerConfig) (http.Handler, error) {
	h, err := newHandler(config)
	if err != nil {
		return nil, err
	}
	return h, nil
}

// LayoutForDeployment derives the exact witness bracket for one leaf of the
// installed Deployment observation graph.
func LayoutForDeployment(leaf workloadobservation.DeploymentProjectionOpeningLayout) Layout {
	return Layout{Projection: leaf.Projection,
		Before: PhaseLayout{Plan: leaf.Before.Plan, Profile: leaf.Before.Profile, Fence: leaf.Before.Fence},
		After:  PhaseLayout{Plan: leaf.After.Plan, Profile: leaf.After.Profile, Fence: leaf.After.Fence}}
}

// NewDeploymentHandler serves the pair of Projection reads from the exact
// installed Deployment graph using one admission check and request budget.
func NewDeploymentHandler(earlier, later HandlerConfig) (http.Handler, error) {
	layout, ok := earlier.Scope.Openings.DeploymentOpeningLayout()
	shared := earlier.Scope
	shared.Layout = later.Scope.Layout
	if !ok || earlier.Scope.Layout != LayoutForDeployment(layout.BeforeProjection) ||
		later.Scope.Layout != LayoutForDeployment(layout.AfterProjection) || shared != later.Scope ||
		earlier.CallerURI != later.CallerURI || earlier.CallerSPKI != later.CallerSPKI || earlier.Timeout != later.Timeout ||
		earlier.Native.Slot != later.Native.Slot || earlier.Native.Applied != later.Native.Applied {
		return nil, ErrConfig
	}
	first, err := newHandler(earlier)
	if err != nil {
		return nil, err
	}
	second, err := newHandler(later)
	if err != nil {
		return nil, err
	}
	first.later = second
	return first, nil
}

func newHandler(config HandlerConfig) (*handler, error) {
	scope, err := installScope(config.Scope)
	key, native := config.Scope.Key, config.Native
	if err != nil || !ownerhttp.ValidPeerURI(config.CallerURI) || config.CallerURI == scope.owner.Identity ||
		config.CallerSPKI == ([sha256.Size]byte{}) || config.Claims == nil ||
		config.Timeout <= 0 || config.Timeout > vaultkv.MaxOperationTime ||
		!scope.Openings.MatchesReceiptSigner(scope.Layout.Projection, config.Signer) ||
		!config.Before.valid() || !config.After.valid() || native.Witnesses != nil ||
		native.OwnerURI != scope.owner.Identity || native.Slot.Address != key.Address ||
		native.Slot.OwnerID != key.OwnerID || native.Slot.TargetID != key.TargetID {
		return nil, ErrConfig
	}
	native.Witnesses = witnessReaders{
		clients: [2]PhaseClients{config.Before, config.After},
		layouts: [2]PhaseLayout{scope.Layout.Before, scope.Layout.After},
	}
	reader, err := vaultprojection.NewScopedWorkloadReader(native)
	if err != nil {
		return nil, ErrConfig
	}
	return &handler{scope: scope, caller: config.CallerURI, callerSPKI: config.CallerSPKI, reader: reader,
		claims: config.Claims, signer: config.Signer, timeout: config.Timeout, inflight: make(chan struct{}, 32)}, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL == nil || r.RequestURI != Path || r.URL.EscapedPath() != Path || r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	now := time.Now()
	if !h.authorized(r, now) {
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
		http.Error(w, "invalid Projection request", http.StatusBadRequest)
		return
	}
	if r.ContentLength > maxRequestBytes {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	select {
	case h.inflight <- struct{}{}:
		defer func() { <-h.inflight }()
	default:
		projectionUnavailable(w)
		return
	}
	deadline := now.Add(h.timeout)
	if expires := r.TLS.PeerCertificates[0].NotAfter; expires.Before(deadline) {
		deadline = expires
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	deadline, _ = ctx.Deadline()
	_ = http.NewResponseController(w).SetReadDeadline(deadline)
	bounded := http.MaxBytesReader(w, r.Body, maxRequestBytes)
	defer bounded.Close()
	body, err := io.ReadAll(bounded)
	if ctx.Err() != nil {
		projectionUnavailable(w)
		return
	}
	var overflow *http.MaxBytesError
	if errors.As(err, &overflow) {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	var packet request
	if err != nil || !jwsv1.DecodeCanonical(body, &packet) || !packet.valid() {
		http.Error(w, "invalid Projection request", http.StatusBadRequest)
		return
	}
	selected := h
	verified, err := selected.scope.verify(time.Now(), packet)
	if err != nil && h.later != nil {
		selected = h.later
		verified, err = selected.scope.verify(time.Now(), packet)
	}
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	ctx, finish := context.WithDeadline(ctx, verified.opening.Deadline())
	defer finish()
	deadline, _ = ctx.Deadline()
	live := func(now time.Time) bool { return ctx.Err() == nil && now.Before(deadline) && h.authorized(r, now) }
	if !live(time.Now()) {
		projectionUnavailable(w)
		return
	}
	reply, err := selected.observe(ctx, packet, verified, live)
	if errors.Is(err, ErrClaimDenied) && live(time.Now()) {
		http.Error(w, "Projection claim denied", http.StatusPreconditionFailed)
		return
	}
	if err != nil || !live(time.Now()) {
		projectionUnavailable(w)
		return
	}
	encoded, err := canonical(reply)
	if err != nil || len(encoded) > maxResponseBytes || !live(time.Now()) {
		projectionUnavailable(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(encoded)
}

func (h *handler) authorized(r *http.Request, now time.Time) bool {
	if r.ProtoMajor != 2 || r.TLS == nil || len(r.Header.Values("Authorization")) != 0 ||
		!ownerhttp.PeerValidAt(*r.TLS, now) {
		return false
	}
	leaf := r.TLS.PeerCertificates[0]
	key, _ := leaf.PublicKey.(ed25519.PublicKey)
	return ownerhttp.MatchesPeerURI(leaf, h.caller) && len(leaf.RawSubjectPublicKeyInfo) != 0 &&
		sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == h.callerSPKI && !h.scope.Openings.UsesSigningKey(key)
}

func projectionUnavailable(w http.ResponseWriter) {
	http.Error(w, "Projection observation unavailable", http.StatusServiceUnavailable)
}

func (h *handler) observe(ctx context.Context, packet request, verified verifiedRead, live func(time.Time) bool) (response, error) {
	step := h.scope.Layout.Projection
	opening := verified.opening
	signed, err := h.claims.Claim(ctx, packet.Openings.Projection, step, opening.SelectorDigest(), packet.Predecessors)
	now := time.Now()
	if errors.Is(err, ErrClaimDenied) && live(now) {
		return response{}, ErrClaimDenied
	}
	if err != nil || !live(now) {
		return response{}, errEvidence
	}
	reserved, err := h.scope.Openings.VerifyReservation(now, signed, opening)
	if err != nil || opening.VerifyClaim(now, packet.Predecessors, reserved.Claim) != nil {
		return response{}, errEvidence
	}
	state := &witnessState{opening: opening, proof: packet.Proof,
		phases: [2]PhaseOpenings{packet.Openings.Before, packet.Openings.After}, verified: verified.phase, live: live,
		permit: ProjectionPermit{Opening: packet.Openings.Projection, Reservation: signed, Step: step, Selector: opening.SelectorDigest()},
	}
	// The installed authority obtains this request's exact signed Projection
	// permit from the same context that drives the native reads.
	read := context.WithValue(ctx, witnessKey{}, state)
	projection, err := h.reader.Read(read, opening, step, verified.metadata)
	measured := time.Now().UTC()
	if err != nil || !live(measured) || measured.Before(reserved.Claim.ClaimedAt) {
		return response{}, errEvidence
	}
	evidence := result{Decision: decisionDenied, MeasuredAt: measured}
	if projection != nil {
		if *projection != verified.projection || state.next != 2*witnessCallsPerPhase {
			return response{}, errEvidence
		}
		evidence.Decision, evidence.Projection = decisionConfirmed, projection
		evidence.Witnesses = append(evidence.Witnesses, state.outcomes[0][:]...)
		evidence.Witnesses = append(evidence.Witnesses, state.outcomes[1][:]...)
	}
	digest, err := evidence.digest()
	if err != nil {
		return response{}, errEvidence
	}
	now = time.Now()
	if !live(now) {
		return response{}, errEvidence
	}
	receipt, err := h.signer.Sign(now, workloadobservation.OwnerReceipt{
		Slot: reserved.Slot, ResultDigest: digest, MeasuredAt: measured,
	})
	if err != nil {
		return response{}, errEvidence
	}
	reply := response{Version: packetVersion, Claim: reserved.Claim, Result: evidence, Receipt: receipt}
	if _, err := verified.checkResponse(time.Now(), reply, packet.Predecessors); err != nil {
		return response{}, errEvidence
	}
	return reply, nil
}
