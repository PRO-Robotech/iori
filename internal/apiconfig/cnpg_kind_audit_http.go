// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/google/uuid"
)

const cnpgKindObservationLimit = 4 << 20

type cnpgKindObservationResponse struct {
	Version     int                                    `json:"version"`
	Observation dbordereffect.CNPGKindAuditObservation `json:"observation"`
	Signature   []byte                                 `json:"signature"`
}

// Sign a positive CREATE observation from the local original source. The
// central journal cannot produce this proof, and never attests absence.
func (a *cnpgAuditCutAuthority) signKindCreateObservation(ctx context.Context, query dbordereffect.CNPGNativeAuditCutQuery) (cnpgKindObservationResponse, error) {
	var none cnpgKindObservationResponse
	if a.kind == nil || query.Create.WebhookName != a.webhookName || !a.epoch.AllowsCreateCutRequest(query) {
		return none, dborderowner.ErrDenied
	}
	if !a.publicationReady() {
		return none, dborderowner.ErrUnavailable
	}
	observation, err := a.kind.ReadObservation(ctx, query)
	if err != nil {
		return none, err
	}
	message, err := observation.ProofBody()
	if err != nil || ctx.Err() != nil || !a.publicationReady() {
		clear(observation.Event)
		return none, dborderowner.ErrUnavailable
	}
	return cnpgKindObservationResponse{Version: 2, Observation: observation, Signature: ed25519.Sign(a.signingKey, message)}, nil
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
