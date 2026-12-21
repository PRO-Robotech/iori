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
	Order     dborderowner.EffectOrder                   `json:"order"`
	Query     dbordereffect.CNPGMaterialQuery            `json:"query"`
	Challenge string                                     `json:"challenge"`
	Published *dbordereffect.CNPGPublishedBindingRequest `json:"published,omitempty"`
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
	if q.Published != nil && (!q.Published.Valid() || q.Published.Order != q.Order || q.Published.Material != q.Query ||
		q.Published.ObservationID == q.Challenge) {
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
	Published *dbordereffect.CNPGPublishedBindingProof `json:"published,omitempty"`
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
	if (q.Material.Published == nil) != (proof.Published == nil) {
		return false
	}
	if proof.Published != nil {
		publishedSource := proof.Published.Source
		publishedSource.ObservedAt, publishedSource.ValidUntil = source.ObservedAt, source.ValidUntil
		if publishedSource != source || !proof.Published.Confirms(*q.Material.Published, source.ObservedAt) ||
			proof.Published.Source.ValidUntil.After(q.ExpiresAt) || proof.Published.Source.ValidUntil.After(proof.Approval.ValidUntil) {
			return false
		}
	}
	message, err := cnpgKindMaterialEvidenceMessage(q, proof)
	return err == nil && ed25519.Verify(key, message, proof.Signature)
}

func (r *cnpgKindReader) captureInstalledMaterial(ctx context.Context, selector cnpgKindQualificationSelector) (cnpgKindMaterialEvidence, error) {
	var empty cnpgKindMaterialEvidence
	broker := r.audit.migrationBroker
	if selector.Material == nil || (selector.Material.Published != nil && (broker == nil || broker.peer == nil)) || !r.audit.armed(ctx) {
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
	if selector.Material.Published != nil {
		actor, err := broker.peer.guardActor(ctx, cnpgKindQualifierAccountPath)
		if err != nil || result.Published == nil || result.Published.Source.Reader != actor || ctx.Err() != nil {
			return empty, dborderowner.ErrDenied
		}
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
	err := p.observeMaterial(ctx, audit, cfg, request, func(ctx context.Context, observed cnpgMaterialObservation, reader *dbordereffect.CNPGMaterialReader) error {
		source, err := observed.current.SourceProof(query.Order, observed.plan.Digest, observed.target, query.Query)
		if err != nil {
			return err
		}
		approval, err := observed.confirmWriters(ctx, audit, source, provenance)
		if err != nil {
			return err
		}
		result = cnpgKindMaterialEvidence{Current: observed.current, Source: source, Approval: approval}
		if query.Published == nil {
			return nil
		}
		if observed.plan.Digest != query.Published.ProviderPlanDigest {
			return dborderowner.ErrDenied
		}
		proof, err := observeCNPGPublishedBinding(ctx, audit, query, reader, observed, source, approval, provenance)
		if err != nil {
			return err
		}
		result.Published = &proof
		return nil
	})
	if err != nil {
		return cnpgKindMaterialEvidence{}, err
	}
	return result, nil
}

func observeCNPGPublishedBinding(ctx context.Context, audit *cnpgAuditCutAuthority, query cnpgKindMaterialQuery,
	reader *dbordereffect.CNPGMaterialReader, observed cnpgMaterialObservation, source dbordereffect.CNPGMaterialSourceProof,
	approval dbordereffect.CNPGMaterialWriterApproval, provenance cnpgMaterialProvenance,
) (dbordereffect.CNPGPublishedBindingProof, error) {
	var empty dbordereffect.CNPGPublishedBindingProof
	_, ok := ctx.Deadline()
	if !ok || query.Published == nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	source.ValidUntil = earliestAssignmentOpenBaoV2Time(ctx, approval.ValidUntil)
	if !observed.current.RuntimeRole.PasswordExpiry.IsZero() {
		source.ValidUntil = earliestAssignmentOpenBaoV2Time(ctx, source.ValidUntil, observed.current.RuntimeRole.PasswordExpiry)
	}
	material, err := reader.ReadSecrets(ctx, source.SecretQuery())
	defer clear(material.Password)
	if err != nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	identity, until, err := dbordereffect.VerifyCNPGPublishedBindingMaterial(ctx, source, material)
	if err != nil {
		return empty, err
	}
	current, err := reader.ReadCurrent(ctx, query.Query)
	if err != nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	current.MeasuredAt = observed.current.MeasuredAt
	if current != observed.current {
		return empty, dborderowner.ErrDenied
	}
	checked, err := observed.confirmWriters(ctx, audit, source, provenance)
	if err != nil || checked.AccountPKI != approval.AccountPKI || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	source.ObservedAt, source.ValidUntil = time.Now().UTC(), earliestAssignmentOpenBaoV2Time(ctx, until, checked.ValidUntil)
	return dbordereffect.CNPGPublishedBindingProof{Request: *query.Published, Source: source, SQL: identity}, nil
}

func newCNPGKindMaterialEvidenceReader(client cnpgKindQualificationCall, key ed25519.PublicKey, qualifier string) readCNPGKindMaterialEvidence {
	return func(ctx context.Context, order dborderowner.EffectOrder, query dbordereffect.CNPGMaterialQuery) (cnpgKindMaterialEvidence, error) {
		return readCNPGKindMaterialSelection(ctx, client, key, qualifier, order, query, nil)
	}
}

func newCNPGKindPublishedBindingReader(client cnpgKindQualificationCall, key ed25519.PublicKey, qualifier string) dbordereffect.ConfirmCNPGPublishedBinding {
	return func(ctx context.Context, q dbordereffect.CNPGPublishedBindingRequest) (dbordereffect.CNPGPublishedBindingProof, error) {
		proof, err := readCNPGKindMaterialSelection(ctx, client, key, qualifier, q.Order, q.Material, &q)
		if err != nil || proof.Published == nil {
			return dbordereffect.CNPGPublishedBindingProof{}, dborderowner.ErrUnavailable
		}
		return *proof.Published, nil
	}
}

func readCNPGKindMaterialSelection(ctx context.Context, client cnpgKindQualificationCall, key ed25519.PublicKey, qualifier string,
	order dborderowner.EffectOrder, query dbordereffect.CNPGMaterialQuery, published *dbordereffect.CNPGPublishedBindingRequest,
) (cnpgKindMaterialEvidence, error) {
	var empty cnpgKindMaterialEvidence
	nonce, err := uuid.NewRandom()
	if err != nil {
		return empty, dborderowner.ErrUnavailable
	}
	window := cnpgKindQualificationLifetime
	if published != nil {
		window = dborderowner.DatabaseProviderProbeLifetime
	}
	deadline := earliestAssignmentOpenBaoV2Time(ctx, time.Now().Add(window)).Truncate(time.Microsecond)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	selector := cnpgKindQualificationSelector{ExpiresAt: deadline,
		Material: &cnpgKindMaterialQuery{Order: order, Query: query, Challenge: nonce.String(), Published: published}}
	reply, err := readCNPGKindQualificationResponse(ctx, client, &selector)
	if err != nil {
		return empty, err
	}
	if reply.Material == nil || reply.Metadata != nil || reply.Capture != nil || !selector.acceptsMaterial(*reply.Material, key, qualifier, time.Now()) {
		return empty, dborderowner.ErrDenied
	}
	return *reply.Material, nil
}
