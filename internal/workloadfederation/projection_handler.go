// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// WorkloadProjectionHandlerConfig pins one installed projection scope and its
// mTLS readers. With a Job target set, only that target's Job queries are valid.
type WorkloadProjectionHandlerConfig struct {
	InstallationID string
	ClusterID      string
	JobTargetID    string
	Vault          vaultkv.Endpoint
	Callers        []string
	Timeout        time.Duration
}

// NewWorkloadProjectionHandler serves fresh projections at WorkloadProjectionPath.
// The source independently authorizes the query and confirms the approved and
// applied ACLs. Its nil result denotes an authoritative absence.
func NewWorkloadProjectionHandler(cfg WorkloadProjectionHandlerConfig, source WorkloadProjectionReader) (http.Handler, error) {
	if !installedApprovalReaders(source) || !jwsv1.ValidID(cfg.InstallationID) || !jwsv1.ValidID(cfg.ClusterID) ||
		cfg.Vault.AuthMode != vaultkv.AuthProtectedOAuth || cfg.Vault.Validate() != nil ||
		(cfg.JobTargetID != "" && !jwsv1.ValidID(cfg.JobTargetID)) || cfg.Timeout < 0 ||
		cfg.Timeout > workloadProjectionBudget || len(cfg.Callers) == 0 {
		return nil, ErrApprovalUnavailable
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = workloadProjectionBudget
	}
	callers := make(map[string]struct{}, len(cfg.Callers))
	for _, peer := range cfg.Callers {
		if _, exists := callers[peer]; exists || !ownerhttp.ValidPeerURI(peer) {
			return nil, ErrApprovalUnavailable
		}
		callers[peer] = struct{}{}
	}
	return &workloadProjectionHandler{installation: cfg.InstallationID, cluster: cfg.ClusterID, jobTarget: cfg.JobTargetID,
		vault: cfg.Vault, callers: callers, timeout: cfg.Timeout, source: source}, nil
}

type workloadProjectionHandler struct {
	installation, cluster, jobTarget string
	vault                            vaultkv.Endpoint
	callers                          map[string]struct{}
	timeout                          time.Duration
	source                           WorkloadProjectionReader
}

func (h *workloadProjectionHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !h.validPeer(r.TLS) || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("X-Vault-Token")) != 0 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.URL.Path != WorkloadProjectionPath || r.URL.RawPath != "" || r.URL.ForceQuery || r.URL.RawQuery != "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	media, parameters, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if charset, present := parameters["charset"]; err != nil || media != "application/json" ||
		(present && !strings.EqualFold(charset, "utf-8")) || len(r.Header.Values("Content-Type")) != 1 ||
		len(r.Header.Values("Content-Encoding")) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := http.NewResponseController(w).SetReadDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	var request workloadProjectionRequest
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, workloadProjectionLimit))
	if err != nil {
		var oversized *http.MaxBytesError
		if errors.As(err, &oversized) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
		return
	}
	if !jwsv1.DecodeCanonical(raw, &request) || request.Version != workloadProjectionVersion || !jwsv1.ValidJTI(request.RequestID) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	query := request.Query.projectionQuery()
	if !acceptsWorkloadProjection(query, h.installation, h.cluster, h.jobTarget, h.vault) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if ctx.Err() != nil || !h.validPeer(r.TLS) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	projection, err := h.source.ReadWorkloadProjection(ctx, query)
	if err != nil || ctx.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	now := time.Now().UTC()
	reply := workloadProjectionResponse{workloadProjectionRequest: request, Result: "missing", MeasuredAt: now, ReadAt: now}
	if projection != nil {
		if projection.Query != query || projection.Expected != projection.Applied || !projection.Applied.Valid() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		expected := workloadProjectionValueWire(projection.Expected)
		applied := workloadProjectionValueWire(projection.Applied)
		reply.Result, reply.Expected, reply.Applied = "confirmed", &expected, &applied
	}
	encoded, err := canonicalProjectionJSON(reply)
	if err != nil || len(encoded) > workloadProjectionLimit || ctx.Err() != nil || !h.validPeer(r.TLS) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(encoded)
}

func (h *workloadProjectionHandler) validPeer(state *tls.ConnectionState) bool {
	if state == nil || state.Version != tls.VersionTLS13 || !ownerhttp.PeerValidAt(*state, time.Now()) {
		return false
	}
	leaf := state.PeerCertificates[0]
	if len(leaf.URIs) != 1 {
		return false
	}
	peer := leaf.URIs[0].String()
	_, allowed := h.callers[peer]
	return allowed && ownerhttp.MatchesPeerURI(leaf, peer)
}

func (query workloadProjectionQueryWire) projectionQuery() WorkloadProjectionQuery {
	return WorkloadProjectionQuery{Scope: query.Scope, Vault: vaultkv.Endpoint(query.Vault), FenceTargetID: query.FenceTargetID,
		ProtectedTargetsDigest: query.ProtectedTargetsDigest, FenceInventoryDigest: query.FenceInventoryDigest,
		MaterialDigest: query.MaterialDigest, ACLDigest: query.ACLDigest, VaultAudience: query.VaultAudience,
		ServiceAccountID: query.ServiceAccountID, ClientID: query.ClientID, Job: query.Job}
}
