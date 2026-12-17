// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/guardtiming"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/google/uuid"
	"github.com/gowebpki/jcs"
)

type ProjectionCandidateSource interface {
	ReadCandidate(context.Context, ProjectionCandidateRequest) (*ProjectionCandidate, error)
}

type AppliedCandidateReader interface {
	// The reader calls authorize synchronously before reading the native ACL.
	// Only a passive journal read may overlap authorization. A successful
	// observation requires confirmation after a fresh candidate read.
	ObserveProtectedAppliedCandidate(ctx context.Context, installation, profile, subject string, authorize func() (ACLProfile, bool)) (AppliedProjection, error)
	ConfirmAppliedCandidate(ctx context.Context, installation, profile, subject string, expected AppliedProjection) error
}

type ProtectedProjectionHandlerConfig struct {
	InstallationID string
	ProfileDigest  string
	Audience       string
	Callers        []string
	SigningKey     SigningKey
}

// NewProtectedProjectionHandler serves the existing v2 read-back protocol.
// The handler can only read the Iori candidate and the applied Vault ACL; it
// has no reconciliation, credential handoff, or KV value interface.
func NewProtectedProjectionHandler(cfg ProtectedProjectionHandlerConfig, candidates ProjectionCandidateSource, applied AppliedCandidateReader) (http.Handler, error) {
	if candidates == nil || applied == nil || !jwsv1.ValidID(cfg.InstallationID) || !sha256Tag.MatchString(cfg.ProfileDigest) ||
		!trustName.MatchString(cfg.Audience) || !validSigningKey(cfg.SigningKey) || len(cfg.Callers) == 0 {
		return nil, errors.New("invalid protected Vault projection owner configuration")
	}
	callers := make(map[string]struct{}, len(cfg.Callers))
	for _, peer := range cfg.Callers {
		if !validCaller(peer) || !ownerhttp.ValidPeerURI(peer) {
			return nil, errors.New("invalid protected Vault projection caller")
		}
		callers[peer] = struct{}{}
	}
	cfg.SigningKey.Key = slices.Clone(cfg.SigningKey.Key)
	return &protectedProjectionHandler{config: cfg, candidates: candidates, applied: applied, callers: callers, responseNow: time.Now}, nil
}

type protectedProjectionHandler struct {
	config      ProtectedProjectionHandlerConfig
	candidates  ProjectionCandidateSource
	applied     AppliedCandidateReader
	callers     map[string]struct{}
	responseNow func() time.Time
}

func (h *protectedProjectionHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != projectionOwnerPath || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	started := time.Now().UTC()
	if r.TLS == nil || r.TLS.Version < tls.VersionTLS13 || !ownerhttp.PeerValidAt(*r.TLS, started) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	if len(leaf.URIs) != 1 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	peer := leaf.URIs[0].String()
	if _, known := h.callers[peer]; !known || !ownerhttp.MatchesPeerURI(leaf, peer) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRoleOwnerRequest))
	var packet roleOwnerRequest
	if err != nil || r.Header.Get("Content-Type") != "application/json" || !jwsv1.DecodeCanonical(body, &packet) ||
		packet.Version != 2 || packet.Caller != peer || packet.InstallationID != h.config.InstallationID ||
		packet.ProfileDigest != h.config.ProfileDigest || !sha256Tag.MatchString(packet.MetadataHash) ||
		!jwsv1.ValidJTI(packet.AttemptID) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	expires, ok := projectionReadDeadline(packet, started)
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), expires)
	defer cancel()
	proof, ok := h.readProof(ctx, packet, expires)
	if !ok || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	response, err := json.Marshal(roleOwnerResponse{Version: 2, AttemptID: packet.AttemptID, MetadataHash: packet.MetadataHash, RoleJWS: proof})
	if err == nil {
		response, err = jcs.Transform(response)
	}
	// The context timer may still be pending when the wire deadline is reached.
	if err != nil || ctx.Err() != nil || !h.responseNow().Before(expires) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(response)
}

func projectionReadDeadline(packet roleOwnerRequest, now time.Time) (time.Time, bool) {
	startedMS, startErr := strconv.ParseInt(packet.StartedAtMS, 10, 64)
	deadlineMS, endErr := strconv.ParseInt(packet.DeadlineMS, 10, 64)
	started, deadline := time.UnixMilli(startedMS), time.UnixMilli(deadlineMS)
	return deadline, startErr == nil && endErr == nil && startedMS > 0 && decimal(startedMS) == packet.StartedAtMS &&
		decimal(deadlineMS) == packet.DeadlineMS && !started.After(now) && deadline.After(started) &&
		deadline.Sub(started) <= maxWindow && now.Before(deadline) && deadline.Unix() <= jwsv1.MaxSafeEpoch
}

func (h *protectedProjectionHandler) readProof(ctx context.Context, packet roleOwnerRequest, expires time.Time) (string, bool) {
	started := time.Now()
	wire := packet.Scope
	request := ProjectionCandidateRequest{InstallationID: packet.InstallationID, ProfileDigest: packet.ProfileDigest,
		AttemptID: packet.AttemptID, Scope: ProjectionCandidateSelector{
			AccountID: wire.AccountID, ProjectID: wire.ProjectID, ApplicationID: wire.ApplicationID,
			EnvironmentID: wire.EnvironmentID, Kind: wire.Kind, ResourceID: wire.ResourceID, ResourceVersion: wire.ResourceVersion,
			RPC: wire.RPC, Purpose: wire.Purpose, SubjectID: wire.SubjectID, ClientID: wire.ClientID, IntentID: wire.IntentID,
		}}
	aclCtx := ctx
	if isHumanProjectionSubject(request.Scope.SubjectID) {
		aclCtx = guardtiming.WithOwnerACLReason(ctx)
	}
	var candidate *ProjectionCandidate
	projection, err := h.applied.ObserveProtectedAppliedCandidate(aclCtx, request.InstallationID, request.ProfileDigest, request.Scope.SubjectID, func() (ACLProfile, bool) {
		current, err := h.candidates.ReadCandidate(ctx, request)
		if err != nil || current == nil || current.Scope != request.Scope || current.Operation != wire.Operation ||
			current.ACL.Path != wire.ACLPath || current.ACLDigest != wire.ACLDigest || current.ScopeDigest != wire.ScopeDigest {
			return ACLProfile{}, false
		}
		opening := *current
		candidate = &opening
		return opening.ACL, true
	})
	if candidate == nil {
		guardtiming.ProtectedFailure(ctx, wire.Purpose, guardtiming.OwnerCandidate, started)
		return "", false
	}
	pending := projection == (AppliedProjection{}) && errors.Is(err, vaultkv.ErrConfigACLNotApplied) &&
		isHumanConfigRead(wire.SubjectID, wire.Kind, wire.RPC, wire.Purpose, wire.Operation)
	if err != nil || !projection.Valid() {
		guardtiming.ProtectedFailure(aclCtx, wire.Purpose, guardtiming.OwnerACL, started)
		if !pending {
			return "", false
		}
	}
	latest, err := h.candidates.ReadCandidate(ctx, request)
	if err != nil || latest == nil || *latest != *candidate {
		guardtiming.ProtectedFailure(ctx, wire.Purpose, guardtiming.OwnerRecheck, started)
		return "", false
	}
	if !pending && h.applied.ConfirmAppliedCandidate(ctx, request.InstallationID, request.ProfileDigest, request.Scope.SubjectID, projection) != nil {
		guardtiming.ProtectedFailure(ctx, wire.Purpose, guardtiming.OwnerHead, started)
		return "", false
	}
	now := time.Now().UTC()
	if ctx.Err() != nil || !now.Before(expires) {
		guardtiming.ProtectedFailure(ctx, wire.Purpose, guardtiming.OwnerDeadline, started)
		return "", false
	}
	id, err := uuid.NewRandom()
	if err != nil || id.String() == packet.AttemptID {
		return "", false
	}
	claims := roleClaims{
		evidenceClaims: evidenceClaims{SV: 2, Issuer: h.config.SigningKey.Issuer, Audience: h.config.Audience,
			IssuedAt: now.Unix(), NotBefore: now.Unix(), JTI: id.String(),
			InstallationID: packet.InstallationID, Caller: packet.Caller, AttemptID: packet.AttemptID,
			StartedAtMS: packet.StartedAtMS, DeadlineMS: packet.DeadlineMS},
		MetadataHash: packet.MetadataHash, Role: candidate.Role, Policy: candidate.Policy, RoleDigest: candidate.ScopeDigest,
		ACLDigest: candidate.ACLDigest, VaultProfileDigest: packet.ProfileDigest, VaultPath: candidate.VaultPath,
		ObservedAtMS: decimal(now.UnixMilli()), ProjectionRevision: projection.Revision, ProjectionDigest: projection.Digest,
	}
	proofType := projectionType
	if pending {
		// This result authorizes a fresh observation only. It carries no
		// applied revision and cannot be parsed as an applied ACL proof.
		proofType = projectionPendingType
	}
	proof, err := signEd25519(h.config.SigningKey, proofType, protectedRoleClaims{
		roleClaims: claims, Expiry: projectionNumericDate(expires),
	})
	return proof, err == nil
}
