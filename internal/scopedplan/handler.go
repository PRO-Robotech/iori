// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedplan

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

// ClaimClient reserves only the installed Plan material step. The Plan owner
// accesses it under its independent mTLS credential.
type ClaimClient interface {
	Claim(context.Context, string, uint16, string, []workloadobservation.ObservationOutcome) (string, error)
}

// EffectReader is the Plan owner's independently installed Effect transport.
type EffectReader interface {
	Read(context.Context, string, workloadobservation.ObservationTarget, uint16, []workloadobservation.ObservationOutcome) (
		scopedeffect.Result, workloadobservation.ObservationOutcome, error)
}

type HandlerConfig struct {
	Key       workloadfence.Key
	Layout    workloadobservation.PlanOpeningLayout
	OwnerURI  string
	CallerURI string
	Proofs    *workloadgrant.Verifier
	Openings  *workloadobservation.ObservationOpeningVerifier
	Effect    EffectReader
	Claims    ClaimClient
	Plans     effectreadback.ApprovedWorkloadPlanStore
	Material  effectreadback.WorkloadProfileVerifier
	Signer    *workloadobservation.OwnerReceiptSigner
	Timeout   time.Duration
}

// HandlerVariant binds a Plan bracket to one exact caller URI and TLS SPKI.
type HandlerVariant struct {
	Layout          workloadobservation.PlanOpeningLayout
	CallerURI       string
	CallerKeySHA256 [sha256.Size]byte
}

type handlerPeer struct {
	key     [sha256.Size]byte
	layouts []workloadobservation.PlanOpeningLayout
}

type handler struct {
	config             HandlerConfig
	scope              planScope
	peers              map[string]handlerPeer
	projectionMetadata *projectionMetadataPlanScope
	metadataEffect     ProjectionMetadataEffectReader
}

// NewHandler exposes the scoped Plan read on the installed mTLS reader, with
// the original Plan reader enrollment for this slot supplied as CallerURI.
func NewHandler(config HandlerConfig) (http.Handler, error) {
	return newHandler(config, []HandlerVariant{{Layout: config.Layout, CallerURI: config.CallerURI}}, false)
}

// NewMultiHandler installs disjoint Plan brackets using one reader and signer.
// The shared config's Layout and CallerURI are supplied by variants instead.
func NewMultiHandler(config HandlerConfig, variants []HandlerVariant) (http.Handler, error) {
	if config.Layout != (workloadobservation.PlanOpeningLayout{}) || config.CallerURI != "" {
		return nil, ErrConfig
	}
	return newHandler(config, variants, true)
}

func newHandler(config HandlerConfig, variants []HandlerVariant, pinRequired bool) (http.Handler, error) {
	if len(variants) == 0 || len(variants) > workloadobservation.MaxObservationOwnerLayouts ||
		config.Timeout <= 0 || config.Timeout > vaultkv.MaxOperationTime ||
		!configured(config.Plans, config.Claims, config.Effect, config.Material, config.Signer) {
		return nil, ErrConfig
	}
	owner := &handler{config: config, peers: make(map[string]handlerPeer)}
	steps := make(map[uint16]struct{})
	keys := make(map[[sha256.Size]byte]string)
	for _, variant := range variants {
		scope, err := newPlanScope(config.Key, variant.Layout, config.OwnerURI, config.Proofs, config.Openings)
		if err != nil || !ownerhttp.ValidPeerURI(variant.CallerURI) || variant.CallerURI == config.OwnerURI ||
			(pinRequired && (variant.CallerKeySHA256 == [sha256.Size]byte{} ||
				!config.Openings.MatchesReceiptSigner(variant.Layout.Material, config.Signer))) {
			return nil, ErrConfig
		}
		for _, step := range []uint16{variant.Layout.Before, variant.Layout.Material, variant.Layout.After} {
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

func configured(dependencies ...any) bool {
	for _, dependency := range dependencies {
		value := reflect.ValueOf(dependency)
		switch value.Kind() {
		case reflect.Invalid:
			return false
		case reflect.Pointer, reflect.Func, reflect.Map, reflect.Chan, reflect.Slice:
			if value.IsNil() {
				return false
			}
		}
	}
	return true
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	path, limit := Path, maxRequestBytes
	if h.projectionMetadata != nil {
		path, limit = ProjectionMetadataPath, maxProjectionMetadataPlanBytes
	}
	if r.URL == nil || r.RequestURI != path || r.URL.EscapedPath() != path || r.URL.ForceQuery || r.URL.RawQuery != "" {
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
		http.Error(w, "invalid Plan request", http.StatusBadRequest)
		return
	}
	if r.ContentLength > int64(limit) {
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
	bounded := http.MaxBytesReader(w, r.Body, int64(limit))
	defer bounded.Close()
	raw, err := io.ReadAll(bounded)
	var overflow *http.MaxBytesError
	if ctx.Err() != nil {
		planUnavailable(w)
		return
	}
	if errors.As(err, &overflow) {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	if err != nil {
		http.Error(w, "invalid Plan request", http.StatusBadRequest)
		return
	}
	openings, verified, err := h.verifyRead(time.Now(), raw, peer)
	if err == ownerhttp.ErrInvalidRequest {
		http.Error(w, "invalid Plan request", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	ctx, finish := context.WithDeadline(ctx, verified.openings.Material.Deadline())
	defer finish()
	if ctx.Err() != nil || !h.authorized(r, time.Now()) {
		planUnavailable(w)
		return
	}
	reply, err := h.observe(ctx, openings, verified)
	if err != nil || ctx.Err() != nil || !h.authorized(r, time.Now()) {
		planUnavailable(w)
		return
	}
	body, err := json.Marshal(reply)
	if err != nil || len(body) > maxResponseBytes || ctx.Err() != nil || !h.authorized(r, time.Now()) {
		planUnavailable(w)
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

func planUnavailable(w http.ResponseWriter) {
	http.Error(w, "Plan observation unavailable", http.StatusServiceUnavailable)
}

func (h *handler) verifyRead(now time.Time, raw []byte, peer handlerPeer) (workloadobservation.PlanOpeningSet, planRead, error) {
	if h.projectionMetadata != nil {
		var packet projectionMetadataPlanRequest
		if !decodePacket(raw, &packet) || !packet.valid() {
			return workloadobservation.PlanOpeningSet{}, planRead{}, ownerhttp.ErrInvalidRequest
		}
		read, err := h.projectionMetadata.verify(now, packet)
		return packet.Openings, read, err
	}
	var packet request
	if !decodePacket(raw, &packet) || !packet.valid() {
		return workloadobservation.PlanOpeningSet{}, planRead{}, ownerhttp.ErrInvalidRequest
	}
	read, err := h.scope.verifyLayouts(now, packet, peer.layouts)
	return packet.Openings, read, err
}

func (h *handler) observe(ctx context.Context, openings workloadobservation.PlanOpeningSet, verified planRead) (_ response, err error) {
	readEffect := h.readEffectFunc()
	verifyReservation := h.config.Openings.VerifyReservation
	var timing *workloadobservation.ProjectionMetadataTiming
	if h.projectionMetadata != nil {
		verifyReservation = h.config.Openings.VerifyProjectionMetadataReservation
		phase := "opening"
		if verified.layout.Before == workloadobservation.ProjectionMetadataTransitionStep+1 {
			phase = "closing"
		}
		timing = workloadobservation.NewProjectionMetadataTiming(ctx)
		defer func() { timing.Log(ctx, "Iori projection metadata Plan timing", err, slog.String("phase", phase)) }()
	}
	var evidence planEvidence
	var reserved workloadobservation.ReservedObservationStep
	target, layout := verified.openings.Material.Target(), verified.layout
	before := func(ctx context.Context, _ effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
		timing.Enter("before_effect")
		result, outcome, err := readEffect(ctx, openings.Before, target, layout.Before, verified.predecessors)
		if err != nil {
			return effectreadback.WorkloadFenceObservation{}, err
		}
		evidence.Before = fenceEvidence{Result: result, Outcome: outcome}
		fence, err := checkFence(time.Now(), verified.openings.Before, verified.fence, evidence.Before)
		if err != nil || ctx.Err() != nil ||
			verified.checkClaim(time.Now(), verified.openings.Before, verified.predecessors, outcome.Claim) != nil {
			return effectreadback.WorkloadFenceObservation{}, errEvidence
		}
		predecessors := []workloadobservation.ObservationOutcome{outcome}
		timing.Enter("material_claim")
		signed, err := h.config.Claims.Claim(ctx, openings.Material, layout.Material,
			verified.openings.Material.SelectorDigest(), predecessors)
		if err != nil || ctx.Err() != nil {
			return effectreadback.WorkloadFenceObservation{}, errEvidence
		}
		now := time.Now()
		reserved, err = verifyReservation(now, signed, verified.openings.Material)
		if err != nil || verified.checkClaim(now, verified.openings.Material, predecessors, reserved.Claim) != nil {
			return effectreadback.WorkloadFenceObservation{}, errEvidence
		}
		timing.Enter("material")
		return fence, nil
	}
	after := func(ctx context.Context, _ effectreadback.WorkloadFenceQuery,
		material effectreadback.WorkloadPlanMaterialObservation,
	) (effectreadback.WorkloadFenceObservation, error) {
		digest, err := materialDigest(material)
		if err != nil || ctx.Err() != nil {
			return effectreadback.WorkloadFenceObservation{}, errEvidence
		}
		now := time.Now().UTC()
		receipt, err := h.config.Signer.Sign(now, workloadobservation.OwnerReceipt{Slot: reserved.Slot, ResultDigest: digest, MeasuredAt: now})
		if err != nil {
			return effectreadback.WorkloadFenceObservation{}, err
		}
		evidence.Material = workloadobservation.ObservationOutcome{Claim: reserved.Claim, ResultDigest: digest, MeasuredAt: now, Receipt: receipt}
		if err := verified.openings.Material.VerifyOutcome(time.Now(), evidence.Material); err != nil {
			return effectreadback.WorkloadFenceObservation{}, err
		}

		// Only the closing Effect peer receives this prerequisite before the
		// fence bracket is complete. Its step depends on this Plan outcome.
		predecessors := []workloadobservation.ObservationOutcome{evidence.Material}
		timing.Enter("after_effect")
		result, outcome, err := readEffect(ctx, openings.After, target, layout.After, predecessors)
		if err != nil || verified.checkClaim(time.Now(), verified.openings.After, predecessors, outcome.Claim) != nil {
			return effectreadback.WorkloadFenceObservation{}, errEvidence
		}
		evidence.After = fenceEvidence{Result: result, Outcome: outcome}
		return checkFence(time.Now(), verified.openings.After, verified.fence, evidence.After)
	}
	verify := func(ctx context.Context, plan *effectreadback.WorkloadPlan) (bool, error) {
		if !verified.matchPlan(plan) {
			return false, nil
		}
		return h.config.Material(ctx, plan)
	}
	readback, err := effectreadback.ReadFencedApprovedWorkloadPlan(ctx, verified.selection, h.config.Plans, verify, before, after)
	if err != nil {
		return response{}, err
	}
	if readback == nil || evidence.Before.Result.InventoryDigest != verified.inventory {
		return response{Version: verified.version, Status: missingOrMismatch}, nil
	}
	snapshot := readback.Snapshot()
	return response{Version: verified.version, Status: confirmed, Snapshot: &snapshot, Evidence: &evidence}, nil
}

func (h *handler) readEffectFunc() func(context.Context, string, workloadobservation.ObservationTarget, uint16, []workloadobservation.ObservationOutcome) (
	scopedeffect.Result, workloadobservation.ObservationOutcome, error,
) {
	if h.projectionMetadata != nil {
		return h.metadataEffect.ReadProjectionMetadata
	}
	return h.config.Effect.Read
}
