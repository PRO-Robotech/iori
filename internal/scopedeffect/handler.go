// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package scopedeffect serves the read-only Effect step for a scoped observation.
package scopedeffect

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

const (
	Path            = "/v1/scoped-effect-observation"
	maxRequestBytes = 512 << 10
)

var ErrConfig = errors.New("invalid scoped effect owner configuration")

// ClaimClient reserves the exact Effect step under the installed owner
// credentials. It returns the claim authority's signed reservation.
type ClaimClient interface {
	Claim(ctx context.Context, opening string, step uint16, selectorDigest string,
		predecessors []workloadobservation.ObservationOutcome) (string, error)
}

type Caller struct {
	PeerURI string
	Steps   []uint16
}

type Config struct {
	Key      workloadfence.Key
	OwnerURI string
	Callers  []Caller
	Reader   *workloadfence.ScopedObservationReader
	Claims   ClaimClient
	Openings *workloadobservation.ObservationOpeningVerifier
	Signer   *workloadobservation.OwnerReceiptSigner
	Timeout  time.Duration
}

// NewHandler serves one installed physical deployment fence. Mount it on a
// listener that requires and verifies client certificates.
func NewHandler(config Config) (http.Handler, error) {
	if config.Reader == nil {
		return nil, ErrConfig
	}
	return newHandler(config, config.Reader)
}

type fenceReader interface {
	Observe(context.Context, workloadfence.Key, workloadfence.Pair) (workloadfence.Observation, error)
}

type handler struct {
	config     Config
	reader     fenceReader
	peers      map[string]map[uint16]struct{}
	now        func() time.Time
	path       string
	callerSPKI [sha256.Size]byte
}

func newHandler(config Config, reader fenceReader) (*handler, error) {
	if !validOwnerKey(config.Key) || !ownerhttp.ValidPeerURI(config.OwnerURI) || len(config.Callers) == 0 ||
		config.Openings == nil || config.Signer == nil || config.Claims == nil || reader == nil {
		return nil, ErrConfig
	}
	if config.Timeout == 0 {
		config.Timeout = 2 * time.Second
	}
	if config.Timeout < 0 || config.Timeout > vaultkv.MaxOperationTime {
		return nil, ErrConfig
	}
	peers := make(map[string]map[uint16]struct{}, len(config.Callers))
	for _, caller := range config.Callers {
		if !ownerhttp.ValidPeerURI(caller.PeerURI) || peers[caller.PeerURI] != nil || len(caller.Steps) == 0 {
			return nil, ErrConfig
		}
		steps := make(map[uint16]struct{}, len(caller.Steps))
		for _, step := range caller.Steps {
			if _, duplicate := steps[step]; duplicate || step == 0 || step > walauthority.MaxObservationSteps {
				return nil, ErrConfig
			}
			steps[step] = struct{}{}
		}
		peers[caller.PeerURI] = steps
	}
	return &handler{config: config, reader: reader, peers: peers, now: time.Now, path: Path}, nil
}

func validOwnerKey(key workloadfence.Key) bool {
	address := key.Address
	return jwsv1.ValidID(key.InstallationID) && jwsv1.ValidID(key.OwnerID) && jwsv1.ValidID(key.TargetID) &&
		jwsv1.ValidID(address.AccountID) && jwsv1.ValidID(address.ProjectID) &&
		jwsv1.ValidApplicationID(address.ApplicationID) && jwsv1.ValidEnvironmentID(address.EnvironmentID)
}

// ScopedEffectPermit carries the checked opening and reservation to the
// installed late-authority client during the physical read.
type ScopedEffectPermit struct {
	Opening        string
	Reservation    string
	SelectorDigest string
	Step           uint16
}

type permitKey struct{}

type checkedPermit struct {
	ScopedEffectPermit
	key        workloadfence.Key
	pair       workloadfence.Pair
	controller string
	deadline   time.Time
	metadata   bool
}

func ScopedEffectPermitFromContext(ctx context.Context) (ScopedEffectPermit, bool) {
	permit, ok := checkedPermitFromContext(ctx)
	return permit.ScopedEffectPermit, ok
}

func checkedPermitFromContext(ctx context.Context) (checkedPermit, bool) {
	if ctx == nil {
		return checkedPermit{}, false
	}
	permit, ok := ctx.Value(permitKey{}).(checkedPermit)
	return permit, ok
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.EscapedPath() != h.path || r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	steps := h.authorizedSteps(r)
	if steps == nil || len(r.Header.Values("Authorization")) != 0 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	deadline := h.now().Add(h.config.Timeout)
	if expires := r.TLS.PeerCertificates[0].NotAfter; expires.Before(deadline) {
		deadline = expires
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	deadline, _ = ctx.Deadline()
	_ = http.NewResponseController(w).SetReadDeadline(deadline)
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || len(r.Header.Values("Content-Type")) != 1 ||
		len(r.Header.Values("Content-Encoding")) != 0 ||
		(len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8"))) {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if ctx.Err() != nil || !h.now().Before(deadline) {
		http.Error(w, "effect observation unavailable", http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "invalid effect request", http.StatusBadRequest)
		}
		return
	}
	var request Request
	if !jwsv1.DecodeCanonical(body, &request) || !request.valid() {
		http.Error(w, "invalid effect request", http.StatusBadRequest)
		return
	}
	if _, allowed := steps[request.Step]; !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if h.authorizedSteps(r) == nil {
		http.Error(w, "effect observation unavailable", http.StatusServiceUnavailable)
		return
	}
	reply, err := h.read(ctx, request)
	if err != nil || ctx.Err() != nil || !h.now().Before(deadline) || h.authorizedSteps(r) == nil {
		http.Error(w, "effect observation unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(reply)
}

func (h *handler) authorizedSteps(r *http.Request) map[uint16]struct{} {
	if r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, h.now()) {
		return nil
	}
	leaf := r.TLS.PeerCertificates[0]
	if len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return nil
	}
	uri := leaf.URIs[0].String()
	steps := h.peers[uri]
	if steps == nil || !ownerhttp.MatchesPeerURI(leaf, uri) {
		return nil
	}
	if h.path == ProjectionMetadataPath {
		key, _ := leaf.PublicKey.(ed25519.PublicKey)
		if sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != h.callerSPKI || h.config.Openings.UsesSigningKey(key) {
			return nil
		}
	}
	return steps
}

func (h *handler) read(ctx context.Context, request Request) (_ []byte, err error) {
	if ctx.Err() != nil {
		return nil, workloadfence.ErrUnavailable
	}
	owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptEffectRole, Identity: h.config.OwnerURI}
	metadata := h.path == ProjectionMetadataPath
	now := h.now()
	opening, err := verifyOpening(h.config.Openings, metadata, now, request.Opening, owner, request.Step, request.SelectorDigest)
	if err != nil {
		return nil, err
	}
	if metadata && opening.VerifyPredecessors(now, request.Predecessors) != nil {
		return nil, workloadobservation.ErrObservationReservation
	}
	selection, err := SelectionFor(h.config.Key, opening.Target())
	if err != nil {
		return nil, err
	}
	selector, err := selection.selectorDigest(metadata, request.Step)
	if err != nil || selector != request.SelectorDigest {
		return nil, errPacket
	}
	ctx, cancel := context.WithDeadline(ctx, opening.Deadline())
	defer cancel()
	if ctx.Err() != nil || !h.now().Before(opening.Deadline()) {
		return nil, workloadfence.ErrUnavailable
	}
	var timing *workloadobservation.ProjectionMetadataTiming
	if metadata {
		phase, fence := projectionEffectTimingLabels(request.Step)
		timing = workloadobservation.NewProjectionMetadataTiming(ctx)
		ctx = workloadfence.WithObservationStageObserver(ctx, func(stage workloadfence.ObservationStage) {
			timing.Enter(projectionEffectObservationStage(stage))
		})
		defer func() {
			timing.Log(ctx, "Iori projection metadata Effect timing", err, slog.String("phase", phase), slog.String("fence", fence))
		}()
	}
	timing.Enter("claim")
	signed, err := h.config.Claims.Claim(ctx, request.Opening, request.Step, selector, request.Predecessors)
	if err != nil || ctx.Err() != nil {
		return nil, workloadfence.ErrUnavailable
	}
	now = h.now()
	reserved, err := verifyReservation(h.config.Openings, metadata, now, signed, opening)
	if err != nil {
		return nil, err
	}
	if metadata && opening.VerifyClaim(now, request.Predecessors, reserved.Claim) != nil {
		return nil, workloadobservation.ErrObservationReservation
	}
	if ctx.Err() != nil {
		return nil, workloadfence.ErrUnavailable
	}
	target := opening.Target()
	scope := target.Scope
	pair := workloadfence.Pair{Generation: scope.AssignmentGeneration, Revision: scope.SpecRevision, TargetsDigest: scope.ProtectedTargetsDigest}
	deadline, _ := ctx.Deadline()
	ctx = context.WithValue(ctx, permitKey{}, checkedPermit{
		ScopedEffectPermit: ScopedEffectPermit{Opening: request.Opening, Reservation: signed, SelectorDigest: selector, Step: request.Step},
		key:                h.config.Key, pair: pair, controller: target.ControllerID, deadline: deadline, metadata: metadata,
	})
	timing.Enter("physical")
	observed, err := h.reader.Observe(ctx, h.config.Key, pair)
	now = h.now()
	if err != nil || ctx.Err() != nil || !now.Before(opening.Deadline()) ||
		observed.MeasuredAt.Before(reserved.Claim.ClaimedAt) || observed.ReadAt.After(now) {
		return nil, workloadfence.ErrUnavailable
	}
	timing.Enter("receipt")
	result := Result{Selection: selection, State: observed.State, InventoryDigest: observed.InventoryDigest,
		SnapshotID: observed.SnapshotID, MeasuredAt: observed.MeasuredAt.UTC(), ReadAt: observed.ReadAt.UTC(),
		InstalledAt: observed.InstalledAt.UTC()}
	digest, err := result.Digest()
	if err != nil {
		return nil, err
	}
	receipt, err := h.config.Signer.Sign(now, workloadobservation.OwnerReceipt{Slot: reserved.Slot,
		ResultDigest: digest, MeasuredAt: result.MeasuredAt})
	if err != nil {
		return nil, err
	}
	reply, err := canonical(Response{Version: Version, Claim: reserved.Claim, Result: result, Receipt: receipt})
	if ctx.Err() != nil || !h.now().Before(opening.Deadline()) {
		return nil, workloadfence.ErrUnavailable
	}
	return reply, err
}
