// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

type cnpgKindMaterialQuery struct {
	Order     dborderowner.EffectOrder        `json:"order"`
	Query     dbordereffect.CNPGMaterialQuery `json:"query"`
	Challenge string                          `json:"challenge"`
}

func (q cnpgKindMaterialQuery) target() (dbordereffect.CNPGMaterialTarget, error) {
	target, err := dbordereffect.CNPGMaterialTargetForOrder(q.Query.Namespace, q.Order)
	if err != nil || q.Query.Cluster.Name != target.ClusterName || q.Query.Database.Name != target.DatabaseName ||
		q.Query.RuntimeRole.Name != target.RuntimeRoleName || q.Query.PasswordSecret != target.RuntimeRoleName+"-password" ||
		q.Query.TLSSecret.Name != target.ClusterName+"-server-tls" ||
		!jwsv1.ValidID(q.Query.CASecret) || !jwsv1.ValidJTI(q.Query.CASecretUID) || !jwsv1.ValidJTI(q.Query.TLSSecret.UID) ||
		!jwsv1.ValidJTI(q.Query.Cluster.UID) || !jwsv1.ValidJTI(q.Query.Database.UID) || !jwsv1.ValidJTI(q.Query.RuntimeRole.UID) {
		return dbordereffect.CNPGMaterialTarget{}, dborderowner.ErrDenied
	}
	return target, nil
}

func (q cnpgKindMaterialQuery) valid(scope cnpgAuditNamespaceFile) bool {
	if !jwsv1.ValidJTI(q.Challenge) || !validCNPGQualificationOrder(scope.InstallationID, q.Order) ||
		q.Query.Namespace.Scope != q.Order.Key.Scope || q.Query.Namespace.ClusterID != scope.ClusterID ||
		q.Query.Namespace.Namespace != scope.Name || q.Query.Namespace.NamespaceUID != scope.UID {
		return false
	}
	_, err := q.target()
	return err == nil
}

// This journal result carries the native observations and writer attestation
// only. The password, DSN, and TLS material have no representation here.
type cnpgKindMaterialEvidence struct {
	Current   dbordereffect.CNPGMaterialCurrent        `json:"current"`
	Source    dbordereffect.CNPGMaterialSourceProof    `json:"source"`
	Approval  dbordereffect.CNPGMaterialWriterApproval `json:"approval"`
	Signature []byte                                   `json:"signature"`
}

type readCNPGKindMaterialEvidence func(context.Context, dborderowner.EffectOrder, dbordereffect.CNPGMaterialQuery) (cnpgKindMaterialEvidence, error)

func cnpgKindMaterialEvidenceMessage(selector cnpgKindQualificationSelector, proof cnpgKindMaterialEvidence) ([]byte, error) {
	proof.Signature = nil
	body, err := json.Marshal(struct {
		Selector cnpgKindQualificationSelector
		Proof    cnpgKindMaterialEvidence
	}{Selector: selector, Proof: proof})
	if err != nil || len(body) > assignmentCNPGMaterialRequestLimit {
		return nil, dborderowner.ErrInvalid
	}
	return append([]byte("iori/database/cnpg/material-evidence/v1\x00"), body...), nil
}

func (q cnpgKindQualificationSelector) acceptsMaterial(proof cnpgKindMaterialEvidence, key ed25519.PublicKey, qualifier string, now time.Time) bool {
	if q.Material == nil || len(key) != ed25519.PublicKeySize || len(proof.Signature) != ed25519.SignatureSize ||
		proof.Current.Reader != (dbordereffect.WriterIdentity{Username: dbordereffect.CNPGQualificationActorUsername, UID: qualifier}) ||
		!proof.Current.MeasuredAt.Before(q.ExpiresAt) || proof.Current.MeasuredAt.After(now) ||
		proof.Current.MeasuredAt.Before(q.ExpiresAt.Add(-cnpgKindQualificationLifetime-time.Second)) ||
		!now.Before(q.ExpiresAt) || !now.Before(proof.Approval.ValidUntil) ||
		proof.Approval.ValidUntil.After(proof.Current.MeasuredAt.Add(assignmentCNPGMaterialLifetime)) ||
		proof.Approval.AccountPKI != proof.Source.AccountPKIWriters() {
		return false
	}
	target, err := q.Material.target()
	trust := proof.Source.Target.ServerTrust
	if err != nil || trust.TLSSecret != q.Material.Query.TLSSecret ||
		trust.CASecret != (dbordereffect.CNPGMaterialItem{Name: q.Material.Query.CASecret, UID: q.Material.Query.CASecretUID}) {
		return false
	}
	target.ServerTrust = trust
	target.DatabaseOwner = proof.Current.Database.Owner
	source, err := proof.Current.SourceProof(q.Material.Order, proof.Source.ProviderPlanDigest, target, q.Material.Query)
	if err != nil || source != proof.Source {
		return false
	}
	message, err := cnpgKindMaterialEvidenceMessage(q, proof)
	return err == nil && ed25519.Verify(key, message, proof.Signature)
}

func (r *cnpgKindReader) captureInstalledMaterial(ctx context.Context, selector cnpgKindQualificationSelector) (cnpgKindMaterialEvidence, error) {
	var empty cnpgKindMaterialEvidence
	if selector.Material == nil || !r.audit.armed(ctx) {
		return empty, dborderowner.ErrDenied
	}
	pins, err := r.enrolled()
	if err != nil {
		return empty, err
	}
	if _, err := r.openCapture(ctx, pins); err != nil {
		return empty, err
	}
	r.mu.Lock()
	read, key := r.material, r.metadataKey
	r.mu.Unlock()
	if read == nil || len(key) != ed25519.PrivateKeySize || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	result, err := read(ctx, *selector.Material)
	if err != nil || ctx.Err() != nil || !r.audit.armed(ctx) {
		return empty, dborderowner.ErrUnavailable
	}
	body, err := cnpgKindMaterialEvidenceMessage(selector, result)
	if err != nil {
		return empty, err
	}
	result.Signature = ed25519.Sign(key, body)
	return result, nil
}

func (p databaseQualificationCaptureEnrollment) readMaterialEvidence(ctx context.Context, audit *cnpgAuditCutAuthority,
	cfg AssignmentDatabaseQualificationReadConfig, query cnpgKindMaterialQuery, provenance cnpgMaterialProvenance,
) (cnpgKindMaterialEvidence, error) {
	var result cnpgKindMaterialEvidence
	request := cnpgMaterialRequest{Version: 1, Order: query.Order, Query: query.Query, Challenge: query.Challenge}
	err := p.observeMaterial(ctx, audit, cfg, request, func(ctx context.Context, observed cnpgMaterialObservation, _ *dbordereffect.CNPGMaterialReader) error {
		source, err := observed.current.SourceProof(query.Order, observed.plan.Digest, observed.target, query.Query)
		if err != nil {
			return err
		}
		approval, err := observed.confirmWriters(ctx, audit, source, provenance)
		if err == nil {
			result = cnpgKindMaterialEvidence{Current: observed.current, Source: source, Approval: approval}
		}
		return err
	})
	if err != nil {
		return cnpgKindMaterialEvidence{}, err
	}
	return result, nil
}

func newCNPGKindMaterialEvidenceReader(client cnpgKindQualificationCall, key ed25519.PublicKey, qualifier string) readCNPGKindMaterialEvidence {
	return func(ctx context.Context, order dborderowner.EffectOrder, query dbordereffect.CNPGMaterialQuery) (cnpgKindMaterialEvidence, error) {
		var empty cnpgKindMaterialEvidence
		nonce, err := uuid.NewRandom()
		if err != nil {
			return empty, dborderowner.ErrUnavailable
		}
		deadline := time.Now().Add(cnpgKindQualificationLifetime).UTC().Truncate(time.Microsecond)
		ctx, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		selector := cnpgKindQualificationSelector{ExpiresAt: deadline,
			Material: &cnpgKindMaterialQuery{Order: order, Query: query, Challenge: nonce.String()}}
		reply, err := readCNPGKindQualificationResponse(ctx, client, &selector)
		if err != nil {
			return empty, err
		}
		if reply.Material == nil || reply.Metadata != nil || reply.Capture != nil || !selector.acceptsMaterial(*reply.Material, key, qualifier, time.Now()) {
			return empty, dborderowner.ErrDenied
		}
		return *reply.Material, nil
	}
}
