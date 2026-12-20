// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/google/uuid"
)

const cnpgKindObservationLimit = 4 << 20

type cnpgKindObservationResponse struct {
	Version     int                                    `json:"version"`
	Observation dbordereffect.CNPGKindAuditObservation `json:"observation"`
	Signature   []byte                                 `json:"signature"`
}

func (r *assignmentDatabaseOrderAuditReader) readKindObservation(ctx context.Context, query dbordereffect.CNPGNativeAuditCutQuery) (dbordereffect.CNPGKindAuditObservation, []byte, error) {
	var none dbordereffect.CNPGKindAuditObservation
	if r == nil || r.client == nil || ctx == nil || ctx.Err() != nil || r.kindConfiguration == ([sha256.Size]byte{}) ||
		query.Create == (dbordereffect.CNPGCreateAuditQuery{}) || query.Qualification != (dbordereffect.CNPGQualificationAuditQuery{}) {
		return none, nil, dborderowner.ErrInvalid
	}
	body, err := json.Marshal(assignmentDatabaseAuditRequest{Version: 2, Query: query})
	if err != nil {
		return none, nil, dborderowner.ErrInvalid
	}
	raw, err := r.client.Post(ctx, body)
	defer clear(raw)
	if err != nil || ctx.Err() != nil {
		return none, nil, dborderowner.ErrUnavailable
	}
	var response cnpgKindObservationResponse
	if !decodeDatabaseOwnerPacket(raw, &response) || response.Version != 2 || response.Observation.Cut.Query != query ||
		response.Observation.ConfigurationSHA256 != r.kindConfiguration || len(response.Signature) != ed25519.SignatureSize {
		return none, nil, dborderowner.ErrDenied
	}
	return response.Observation, response.Signature, nil
}

// The Kind listener exposes the signed, matched CREATE only. Qualification
// observations stay inside the capture process. Protocol v1 never falls back
// to this route if an external barrier is absent.
func (a *cnpgAuditCutAuthority) serveKindObservation(w http.ResponseWriter, r *http.Request, request assignmentDatabaseAuditRequest) {
	q := request.Query
	if request.Version != 2 || q.Create == (dbordereffect.CNPGCreateAuditQuery{}) || q.Qualification != (dbordereffect.CNPGQualificationAuditQuery{}) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if q.Create.WebhookName != a.webhookName || r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	observation, err := a.kind.ReadObservation(r.Context(), q)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer clear(observation.Event)
	message, err := observation.ProofBody()
	if err != nil || r.Context().Err() != nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	body, err := json.Marshal(cnpgKindObservationResponse{Version: 2, Observation: observation, Signature: ed25519.Sign(a.signingKey, message)})
	defer clear(body)
	if err != nil || len(body) > cnpgKindObservationLimit || r.Context().Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (a *cnpgAuditCutAuthority) kindQualificationAudit(ctx context.Context, q dbordereffect.CNPGQualificationAuditQuery) (dbordereffect.CNPGQualificationAuditBatch, error) {
	var none dbordereffect.CNPGQualificationAuditBatch
	challenge, err := uuid.NewRandom()
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	observation, err := a.kind.ReadObservation(ctx, dbordereffect.CNPGNativeAuditCutQuery{APIServer: a.epoch.APIServer, Qualification: q, Challenge: challenge.String()})
	if err != nil {
		return none, err
	}
	return dbordereffect.CNPGQualificationAuditBatch{Namespace: q.Target.NamespaceTarget, Events: [][]byte{observation.Event}}, nil
}

func (a *cnpgAuditCutAuthority) armed(ctx context.Context) bool {
	if a.kind != nil {
		return a.publicationReady() && a.kind.Check(ctx) == nil
	}
	return a.coverage != nil && a.coverage.Armed()
}

func (a *cnpgAuditCutAuthority) intakeReady() bool {
	if a.kind != nil {
		return a.kind.IntakeReady()
	}
	return a.coverage != nil && a.coverage.IntakeReady()
}
