// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// NewBaoDatabasePublicationConfirmationClient returns a scoped callback for
// BaoDatabaseCertificateControllerConfig.Confirm. Each call makes one fresh
// mTLS read against the installation directory with a new request nonce.
func NewBaoDatabasePublicationConfirmationClient(scope dborderowner.Scope, transport ownerhttp.Config,
) (func(context.Context, dborderowner.Key) (BaoDatabaseDataPKIConfirmation, error), error) {
	return newBaoDatabasePublicationConfirmationClient(scope, transport, "")
}

// NewBaoDatabasePublicationDecisionConfirmationClient requests one precise
// accepted order decision in addition to the selected publication key.
func NewBaoDatabasePublicationDecisionConfirmationClient(scope dborderowner.Scope, transport ownerhttp.Config, decision string,
) (func(context.Context, dborderowner.Key) (BaoDatabaseDataPKIConfirmation, error), error) {
	if !jwsv1.ValidJTI(decision) {
		return nil, dborderowner.ErrInvalid
	}
	return newBaoDatabasePublicationConfirmationClient(scope, transport, decision)
}

func newBaoDatabasePublicationConfirmationClient(scope dborderowner.Scope, transport ownerhttp.Config, decision string,
) (func(context.Context, dborderowner.Key) (BaoDatabaseDataPKIConfirmation, error), error) {
	if !dborderbridge.ValidNativePublicationScope(scope) || len(transport.ClientCertificate.Certificate) == 0 ||
		(transport.Path != "" && transport.Path != dborderbridge.NativePublicationConfirmationPath) {
		return nil, dborderowner.ErrInvalid
	}
	leaf, err := x509.ParseCertificate(transport.ClientCertificate.Certificate[0])
	if err != nil || len(leaf.URIs) != 1 || leaf.URIs[0] == nil || leaf.URIs[0].String() == transport.PeerURI ||
		!ownerhttp.MatchesPeerURI(leaf, leaf.URIs[0].String()) {
		return nil, dborderowner.ErrInvalid
	}
	transport.Path = dborderbridge.NativePublicationConfirmationPath
	transport.RequestLimit = dborderbridge.NativePublicationConfirmationLimit
	transport.ResponseLimit = dborderbridge.NativePublicationConfirmationLimit
	transport.MinTLSVersion = tls.VersionTLS13
	transport.CancelDialWithRequest = true
	if transport.Timeout == 0 || transport.Timeout > dborderowner.DatabaseProviderProbeLifetime {
		transport.Timeout = dborderowner.DatabaseProviderProbeLifetime
	}
	client, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, key dborderowner.Key) (BaoDatabaseDataPKIConfirmation, error) {
		var none BaoDatabaseDataPKIConfirmation
		if ctx == nil || ctx.Err() != nil {
			return none, dborderowner.ErrUnavailable
		}
		if key.Scope != scope {
			return none, dborderowner.ErrDenied
		}
		started := time.Now()
		ctx, cancel := context.WithDeadline(ctx, started.Add(transport.Timeout))
		defer cancel()
		nonce, err := uuid.NewRandom()
		if err != nil {
			return none, dborderowner.ErrUnavailable
		}
		request := dborderbridge.NativePublicationConfirmationRequest{Version: 1, Nonce: nonce.String(), Key: key, DecisionID: decision}
		if !request.Valid() {
			return none, dborderowner.ErrInvalid
		}
		body, err := json.Marshal(request)
		if err != nil {
			return none, dborderowner.ErrUnavailable
		}
		raw, err := client.Post(ctx, body)
		var reply dborderbridge.NativePublicationConfirmationResponse
		if err != nil || !dborderbridge.DecodeNativePublicationPacket(raw, &reply) || !reply.Valid(request, started, time.Now()) {
			return none, dborderowner.ErrUnavailable
		}
		confirmation, err := ConfirmObservedBaoDatabasePublication(key, reply.WriterSessionID, reply.Observation, started)
		if err != nil {
			return none, err
		}
		deadline, _ := ctx.Deadline()
		if deadline.Before(confirmation.Assignment.ValidUntil) {
			confirmation.Assignment.ValidUntil = deadline.UTC()
		}
		if ctx.Err() != nil || !time.Now().Before(confirmation.Assignment.ValidUntil) {
			return none, dborderowner.ErrUnavailable
		}
		return confirmation, nil
	}, nil
}

// ConfirmObservedBaoDatabasePublication binds the D5/D6 callback to an
// already authenticated observation from the active installation writer.
func ConfirmObservedBaoDatabasePublication(key dborderowner.Key, writerSessionID string,
	fact dborderbridge.NativePublicationObservation, started time.Time,
) (BaoDatabaseDataPKIConfirmation, error) {
	if !jwsv1.ValidJTI(writerSessionID) || !fact.ValidFor(key, started, time.Now()) {
		return BaoDatabaseDataPKIConfirmation{}, dborderowner.ErrUnavailable
	}
	if _, err := BuildBaoDatabaseDataCertificate(fact.Publication); err != nil {
		return BaoDatabaseDataPKIConfirmation{}, dborderowner.ErrUnavailable
	}
	fact.Publication.PublishedAt = fact.Publication.PublishedAt.UTC()
	return BaoDatabaseDataPKIConfirmation{
		Publication: fact.Publication, DecisionID: fact.DecisionID, ServerSPKISHA256: fact.ServerSPKISHA256,
		Assignment: DatabaseEnrollmentConfirmation{
			Scope: fact.Publication.Key.Scope, EnrollmentGeneration: fact.Publication.Enrollment.Generation,
			AssignmentID: fact.AssignmentID, AssignmentGeneration: fact.AssignmentGeneration, AssignmentRevision: fact.AssignmentRevision,
			WorkloadServiceAccountID: fact.WorkloadServiceAccountID, WorkloadClientID: fact.WorkloadClientID,
			WriterSessionID: writerSessionID, WALGeneration: fact.WALGeneration, ObservedAt: fact.ObservedAt, ValidUntil: fact.ValidUntil,
		},
	}, nil
}
