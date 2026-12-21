// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

type cnpgKindTLSMetadataQuery struct {
	Caller           string                         `json:"caller"`
	Server           *cnpgServerMetadataRequest     `json:"server,omitempty"`
	Migration        *cnpgMigrationMetadataRequest  `json:"migration,omitempty"`
	OrderObservation *cnpgKindOrderObservationQuery `json:"orderObservation,omitempty"`
}

type cnpgKindTLSMetadataProof struct {
	Revision             dbordereffect.CNPGMaterialRevision            `json:"revision,omitzero"`
	MeasuredAt           time.Time                                     `json:"measuredAt"`
	Signature            []byte                                        `json:"signature"`
	OrderDigest          string                                        `json:"orderDigest,omitempty"`
	ServerTLSSecretUID   string                                        `json:"serverTlsSecretUid,omitempty"`
	MigrationObservation *dbordereffect.CNPGMigrationNativeObservation `json:"migrationObservation,omitempty"`
}

func (q cnpgKindTLSMetadataQuery) scope() (dborderowner.EffectOrder, dbordereffect.NamespaceTarget, string) {
	switch {
	case q.OrderObservation != nil:
		if q.Server == nil && q.Migration == nil {
			return q.OrderObservation.Order, q.OrderObservation.Namespace, q.OrderObservation.Challenge
		}
	case q.Server != nil && q.Migration == nil:
		return q.Server.Query.Order, q.Server.Query.Namespace, q.Server.Challenge
	case q.Server == nil && q.Migration != nil:
		return q.Migration.Query.Order, q.Migration.Query.Namespace, q.Migration.Challenge
	}
	return dborderowner.EffectOrder{}, dbordereffect.NamespaceTarget{}, ""
}

func (q cnpgKindTLSMetadataQuery) valid(scope cnpgAuditNamespaceFile) bool {
	order, namespace, nonce := q.scope()
	if (q.Caller != cnpgKindReaderURI && q.Caller != cnpgKindCaptureCaller) || !jwsv1.ValidJTI(nonce) ||
		!validCNPGQualificationOrder(scope.InstallationID, order) || namespace.Scope != order.Key.Scope ||
		namespace.ClusterID != scope.ClusterID || namespace.Namespace != scope.Name || namespace.NamespaceUID != scope.UID {
		return false
	}
	if q.OrderObservation != nil {
		return q.Caller == cnpgKindCaptureCaller && q.OrderObservation.valid()
	}
	if q.Server != nil {
		return q.Server.Version == 1 && jwsv1.ValidJTI(q.Server.Query.CertificateUID) &&
			q.Server.Query.Revision > 0 && jwsv1.ValidID(q.Server.Query.Secret.Name)
	}
	return q.Migration.Version == 1 && jwsv1.ValidJTI(q.Migration.Query.CertificateUID) &&
		q.Migration.Query.Revision > 0 && jwsv1.ValidID(q.Migration.Query.Target.Name)
}

func (q cnpgKindTLSMetadataQuery) matches(proof cnpgKindTLSMetadataProof, now time.Time) bool {
	if q.OrderObservation != nil {
		return q.Caller == cnpgKindCaptureCaller && q.Server == nil && q.Migration == nil &&
			q.OrderObservation.valid() && q.OrderObservation.matchesProof(proof, now)
	}
	if proof.OrderDigest != "" || proof.ServerTLSSecretUID != "" || proof.MigrationObservation != nil || (q.Server == nil) == (q.Migration == nil) {
		return false
	}
	revision := proof.Revision
	if q.Server != nil {
		query := q.Server.Query
		return revision.Item.Name == query.Secret.Name && jwsv1.ValidJTI(revision.Item.UID) &&
			(query.Secret.UID == "" || revision.Item.UID == query.Secret.UID) &&
			revision.Item.UID != query.CertificateUID && revision.Item.UID != query.Namespace.NamespaceUID &&
			jwsv1.ValidID(revision.ResourceVersion) && revision.ResourceVersion != "0"
	}
	return q.Migration != nil && matchesMigrationMetadata(q.Migration.Query, revision)
}

func cnpgKindTLSMetadataMessage(selector cnpgKindQualificationSelector, proof cnpgKindTLSMetadataProof) ([]byte, error) {
	proof.Signature = nil
	raw, err := json.Marshal(struct {
		Selector cnpgKindQualificationSelector
		Proof    cnpgKindTLSMetadataProof
	}{Selector: selector, Proof: proof})
	if err != nil || len(raw) > assignmentDatabaseAuditLimit {
		return nil, dborderowner.ErrInvalid
	}
	return append([]byte("iori/database/cnpg/tls-secret-metadata/v1\x00"), raw...), nil
}

func (q cnpgKindQualificationSelector) acceptsMetadata(proof cnpgKindTLSMetadataProof, key ed25519.PublicKey, now time.Time) bool {
	if q.Metadata == nil || q.Material != nil || q.Request != (dbordereffect.CNPGQualificationRequest{}) ||
		len(key) != ed25519.PublicKeySize || len(proof.Signature) != ed25519.SignatureSize ||
		!q.Metadata.matches(proof, now) || proof.MeasuredAt.After(now.Add(time.Second)) ||
		proof.MeasuredAt.Before(q.ExpiresAt.Add(-cnpgKindQualificationLifetime-time.Second)) ||
		!proof.MeasuredAt.Before(q.ExpiresAt) || !now.Before(q.ExpiresAt) {
		return false
	}
	message, err := cnpgKindTLSMetadataMessage(q, proof)
	return err == nil && ed25519.Verify(key, message, proof.Signature)
}

func (r *cnpgKindReader) captureInstalledTLSMetadata(ctx context.Context, selector cnpgKindQualificationSelector) (cnpgKindTLSMetadataProof, error) {
	var empty cnpgKindTLSMetadataProof
	query := selector.Metadata
	ns := r.audit.epoch.Namespace
	if ctx == nil || query == nil || !selector.valid(cnpgAuditNamespaceFile{InstallationID: ns.Scope.InstallationID,
		ClusterID: ns.ClusterID, Name: ns.Namespace, UID: ns.NamespaceUID}, "", time.Now()) {
		return empty, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, selector.ExpiresAt)
	defer cancel()
	if !r.audit.armed(ctx) {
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
	cfg, signing := r.grantRead, r.metadataKey
	r.mu.Unlock()
	if cfg == nil || len(signing) != ed25519.PrivateKeySize || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	var proof cnpgKindTLSMetadataProof
	switch {
	case query.OrderObservation != nil:
		proof, err = readCNPGKindOrderObservation(ctx, *cfg, *query.OrderObservation)
	case query.Server != nil:
		proof.Revision, err = readCNPGServerCertificateMetadata(ctx, *cfg, query.Server.Query)
	default:
		proof.Revision, err = readCNPGMigrationCertificateMetadata(ctx, *cfg, query.Migration.Query)
	}
	if err != nil || ctx.Err() != nil || !r.audit.publicationReady() {
		return empty, dborderowner.ErrDenied
	}
	proof.MeasuredAt = time.Now().UTC()
	message, err := cnpgKindTLSMetadataMessage(selector, proof)
	if err != nil {
		return empty, err
	}
	proof.Signature = ed25519.Sign(signing, message)
	if !selector.acceptsMetadata(proof, signing.Public().(ed25519.PublicKey), time.Now()) {
		return empty, dborderowner.ErrDenied
	}
	return proof, nil
}

func readCNPGKindTLSMetadataProof(ctx context.Context, client cnpgKindQualificationCall, query cnpgKindTLSMetadataQuery,
	key ed25519.PublicKey,
) (cnpgKindTLSMetadataProof, error) {
	var empty cnpgKindTLSMetadataProof
	if ctx == nil {
		return empty, dborderowner.ErrInvalid
	}
	deadline := time.Now().Add(cnpgKindQualificationLifetime).UTC().Truncate(time.Microsecond)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	selector := cnpgKindQualificationSelector{Metadata: &query, ExpiresAt: deadline}
	result, err := readCNPGKindQualificationResponse(ctx, client, &selector)
	if err != nil {
		return empty, err
	}
	if result.Metadata == nil || result.Capture != nil || result.Material != nil || result.Profile != nil ||
		!selector.acceptsMetadata(*result.Metadata, key, time.Now()) || ctx.Err() != nil {
		return empty, dborderowner.ErrDenied
	}
	return *result.Metadata, nil
}

type cnpgKindTLSMetadataReaders struct {
	server    dborderbridge.ReadCNPGServerCertificate
	migration readCNPGMigrationMetadata
}

func newCNPGKindTLSMetadataReaders(client cnpgKindQualificationCall, uri string, key ed25519.PublicKey) (cnpgKindTLSMetadataReaders, error) {
	if client == nil || (uri != cnpgKindReaderURI && uri != cnpgKindCaptureCaller) || len(key) != ed25519.PublicKeySize {
		return cnpgKindTLSMetadataReaders{}, dborderowner.ErrInvalid
	}
	read := func(ctx context.Context, query cnpgKindTLSMetadataQuery) (dbordereffect.CNPGMaterialRevision, error) {
		proof, err := readCNPGKindTLSMetadataProof(ctx, client, query, key)
		return proof.Revision, err
	}
	return cnpgKindTLSMetadataReaders{
		server: func(ctx context.Context, q dborderbridge.CNPGServerCertificateQuery) (dbordereffect.CNPGMaterialRevision, error) {
			nonce, err := uuid.NewRandom()
			if err != nil {
				return dbordereffect.CNPGMaterialRevision{}, dborderowner.ErrUnavailable
			}
			return read(ctx, cnpgKindTLSMetadataQuery{Caller: uri, Server: &cnpgServerMetadataRequest{Version: 1, Query: q, Challenge: nonce.String()}})
		},
		migration: func(ctx context.Context, q dborderbridge.CNPGMigrationSecretQuery) (dbordereffect.CNPGMaterialRevision, error) {
			nonce, err := uuid.NewRandom()
			if err != nil {
				return dbordereffect.CNPGMaterialRevision{}, dborderowner.ErrUnavailable
			}
			return read(ctx, cnpgKindTLSMetadataQuery{Caller: uri, Migration: &cnpgMigrationMetadataRequest{Version: 1, Query: q, Challenge: nonce.String()}})
		},
	}, nil
}

func (c *AssignmentDatabaseCNPG) bindKindTLSMetadata(readers cnpgKindTLSMetadataReaders) error {
	if c == nil || c.file.Kubernetes.ServerCA == nil || c.serverCertificate != nil || c.migrationMetadata != nil ||
		readers.server == nil || readers.migration == nil {
		return dborderowner.ErrInvalid
	}
	c.serverCertificate = readers.server
	if c.file.Migration != nil {
		c.migrationMetadata = readers.migration
	}
	return nil
}

type cnpgKindControllerEvidenceReaders struct {
	material  readCNPGKindMaterialEvidence
	published dbordereffect.ConfirmCNPGPublishedBinding
}

func (c *AssignmentDatabaseCNPG) bindKindControllerEvidence(guardFile, keyFile string, existing MTLS) (cnpgKindControllerEvidenceReaders, error) {
	var empty cnpgKindControllerEvidenceReaders
	raw, err := readMaterial(guardFile, maxConfigSize, false)
	if err != nil {
		return empty, dborderowner.ErrUnavailable
	}
	defer clear(raw)
	var profile nativeCNPGWriterGuardFile
	if decodeStrictJSON(raw, &profile, "CNPG TLS metadata controller enrollment") != nil || profile.Version != 3 ||
		profile.Kind == nil || profile.Kind.Reader.TLS != existing || profile.ReadTokenFile != "/var/run/iori/cnpg-native/webhook-inventory.token" {
		return empty, dborderowner.ErrDenied
	}
	kube := c.file.Kubernetes
	getPin, err := profile.Kind.centralServerPinReader(dbordereffect.CNPGWriterGuardAPIServer{
		Origin: kube.Origin, UID: profile.APIServerUID, SPKISHA256: c.serverPin,
	}, kube.CAFile, profile.ReadTokenFile)
	if err != nil {
		return empty, err
	}
	key, err := loadD5LeasePublicKey(keyFile)
	if err != nil || key.Equal(c.approvalKey) {
		return empty, dborderowner.ErrDenied
	}
	signingPin, err := qualificationKeyPin(key)
	if err != nil {
		return empty, err
	}
	client := deferredCNPGKindQualificationClient(profile.Kind.Reader, cnpgKindReaderURI, getPin, signingPin)
	readers, err := newCNPGKindTLSMetadataReaders(client, cnpgKindReaderURI, key)
	if err != nil {
		return empty, err
	}
	if err := c.bindKindTLSMetadata(readers); err != nil {
		return empty, err
	}
	qualifier := c.qualificationActor().UID
	return cnpgKindControllerEvidenceReaders{material: newCNPGKindMaterialEvidenceReader(client, key, qualifier),
		published: newCNPGKindPublishedBindingReader(client, key, qualifier)}, nil
}
