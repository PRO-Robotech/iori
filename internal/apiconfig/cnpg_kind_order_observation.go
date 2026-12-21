// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type cnpgKindOrderObservationOperation string

const (
	cnpgKindObserveServerTLS cnpgKindOrderObservationOperation = "serverTLS"
	cnpgKindObserveMigration cnpgKindOrderObservationOperation = "migration"
)

type cnpgKindOrderObservationQuery struct {
	Version       int                               `json:"version"`
	Operation     cnpgKindOrderObservationOperation `json:"operation"`
	Order         dborderowner.EffectOrder          `json:"order"`
	Namespace     dbordereffect.NamespaceTarget     `json:"namespace"`
	ProfileDigest string                            `json:"profileDigest"`
	Challenge     string                            `json:"challenge"`
}

func (q cnpgKindOrderObservationQuery) valid() bool {
	return q.Version == 1 && (q.Operation == cnpgKindObserveServerTLS || q.Operation == cnpgKindObserveMigration) &&
		validCNPGQualificationOrder(q.Namespace.Scope.InstallationID, q.Order) && q.Namespace.Scope == q.Order.Key.Scope &&
		jwsv1.ValidID(q.Namespace.ClusterID) && q.Namespace.Namespace == databaseInfrastructureNamespace &&
		jwsv1.ValidJTI(q.Namespace.NamespaceUID) && workloaddelivery.ValidMaterialDigest(q.ProfileDigest) && jwsv1.ValidJTI(q.Challenge)
}

func (q cnpgKindOrderObservationQuery) matchesProof(proof cnpgKindTLSMetadataProof, now time.Time) bool {
	if proof.Revision != (dbordereffect.CNPGMaterialRevision{}) {
		return false
	}
	switch q.Operation {
	case cnpgKindObserveServerTLS:
		return workloaddelivery.ValidMaterialDigest(proof.OrderDigest) && proof.MigrationObservation == nil && jwsv1.ValidJTI(proof.ServerTLSSecretUID) &&
			proof.ServerTLSSecretUID != q.Namespace.NamespaceUID
	case cnpgKindObserveMigration:
		seen := proof.MigrationObservation
		return proof.OrderDigest == "" && proof.ServerTLSSecretUID == "" && seen != nil && seen.BootstrapIsImmutable &&
			seen.BootstrapConfigMap.Name == dbordereffect.CNPGMigrationBootstrapConfigMap &&
			seen.BootstrapSQLSHA256 == dbordereffect.CNPGMigrationBootstrapSHA256() &&
			now.Before(seen.Replication.NotAfter) && now.Before(seen.Broker.NotAfter) &&
			proof.MeasuredAt.Before(seen.Replication.NotAfter) && proof.MeasuredAt.Before(seen.Broker.NotAfter)
	default:
		return false
	}
}

func (q cnpgKindOrderObservationQuery) matchesState(fact dbordereffect.CNPGQualificationState) bool {
	return !fact.Closed && fact.Namespace == q.Namespace && fact.ProfileDigest == q.ProfileDigest &&
		fact.Accepted.Admission == fact.Current && fact.Current.Key == q.Order.Key &&
		fact.Current.AttemptID == q.Order.AttemptID && fact.Current.DecisionID == q.Order.DecisionID
}

func (q cnpgKindOrderObservationQuery) matchesProfile(profile dbordereffect.CNPGOrderPlanProfile, proof cnpgKindTLSMetadataProof) bool {
	switch q.Operation {
	case cnpgKindObserveServerTLS:
		return jwsv1.ValidJTI(proof.ServerTLSSecretUID) && proof.ServerTLSSecretUID != profile.AccountCA.CASecret.UID &&
			proof.ServerTLSSecretUID != profile.Namespace.NamespaceUID
	case cnpgKindObserveMigration:
		if !profile.MigrationBootstrap || proof.MigrationObservation == nil {
			return false
		}
		_, err := dbordereffect.DraftCNPGMigrationNativeObjects(profile, q.Order, *proof.MigrationObservation)
		return err == nil
	default:
		return false
	}
}

// readCNPGKindOrderObservation uses the capture enrollment, whose certificate
// callbacks acquire and revoke the existing per-order metadata grants locally.
func readCNPGKindOrderObservation(ctx context.Context, cfg AssignmentDatabaseQualificationReadConfig,
	query cnpgKindOrderObservationQuery,
) (cnpgKindTLSMetadataProof, error) {
	var empty cnpgKindTLSMetadataProof
	cnpg := cfg.CNPG
	if ctx == nil || !query.valid() || cfg.published != nil || cfg.Migration != nil || cnpg == nil ||
		cnpg.file.Kubernetes.ServerCA == nil || cnpg.serverCertificate == nil ||
		query.Namespace != cnpg.namespace(query.Order.Key.Scope, cfg.Registry.ClusterID) || ctx.Err() != nil {
		return empty, dborderowner.ErrDenied
	}
	state, reader, err := cfg.materialState(ctx, query.Order)
	if err != nil {
		return empty, err
	}
	defer state.Close()
	defer reader.CloseIdleConnections()
	if until := state.ValidUntil(); !until.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, until)
		defer cancel()
	}
	fact, profile, err := state.ReadForMaterialGrant(ctx, query.Order)
	if err != nil || !query.matchesState(fact) || ctx.Err() != nil {
		return empty, dborderowner.ErrDenied
	}
	var proof cnpgKindTLSMetadataProof
	switch query.Operation {
	case cnpgKindObserveServerTLS:
		if fact.Frozen {
			return empty, dborderowner.ErrDenied
		}
		proof.OrderDigest = dbordereffect.CNPGQualificationOrderDigest(dborderowner.QualificationOrder{
			Accepted: fact.Accepted, Frozen: fact.Frozen, Closed: fact.Closed,
		})
		proof.ServerTLSSecretUID, err = reader.ReadServerTLSSecretUID(ctx, profile, query.Order)
	case cnpgKindObserveMigration:
		if !profile.MigrationBootstrap {
			return empty, dborderowner.ErrDenied
		}
		readMigration, readErr := cnpg.migrationObservation(reader)
		if readErr != nil {
			return empty, readErr
		}
		observed, readErr := readMigration(ctx, profile, query.Order)
		if readErr != nil {
			return empty, readErr
		}
		proof.MigrationObservation = &observed
	}
	if err != nil {
		return empty, err
	}
	// This read has no TLS callback, so it can confirm that authorization
	// stayed current through the native reads and grant revocation.
	latest, finalProfile, err := state.ReadForMaterialGrant(ctx, query.Order)
	if err != nil || latest != fact || finalProfile != profile || !query.matchesProfile(profile, proof) || ctx.Err() != nil {
		return empty, dborderowner.ErrDenied
	}
	return proof, nil
}

type cnpgKindOrderObservations struct {
	server    func(context.Context, dbordereffect.CNPGOrderPlanProfile, dborderowner.EffectOrder, dborderowner.QualificationOrder) (string, error)
	migration dbordereffect.ReadCNPGMigrationNativeObservation
}

func newCNPGKindOrderObservations(client cnpgKindQualificationCall, key ed25519.PublicKey) (cnpgKindOrderObservations, error) {
	if _, err := qualificationKeyPin(key); client == nil || err != nil {
		return cnpgKindOrderObservations{}, dborderowner.ErrInvalid
	}
	key = bytes.Clone(key)
	read := func(ctx context.Context, operation cnpgKindOrderObservationOperation, profile dbordereffect.CNPGOrderPlanProfile,
		order dborderowner.EffectOrder,
	) (cnpgKindTLSMetadataProof, error) {
		var empty cnpgKindTLSMetadataProof
		digest, err := dbordereffect.CNPGOrderPlanProfileDigest(profile)
		if err != nil || (operation == cnpgKindObserveMigration && !profile.MigrationBootstrap) {
			return empty, dborderowner.ErrInvalid
		}
		if _, err := dbordereffect.CNPGAccountServerTrustCoordinates(profile, order); err != nil {
			return empty, err
		}
		challenge, err := uuid.NewRandom()
		if err != nil {
			return empty, dborderowner.ErrUnavailable
		}
		query := cnpgKindOrderObservationQuery{Version: 1, Operation: operation, Order: order, Namespace: profile.Namespace,
			ProfileDigest: digest, Challenge: challenge.String()}
		if !query.valid() {
			return empty, dborderowner.ErrInvalid
		}
		proof, err := readCNPGKindTLSMetadataProof(ctx, client, cnpgKindTLSMetadataQuery{
			Caller: cnpgKindCaptureCaller, OrderObservation: &query,
		}, key)
		if err != nil {
			return empty, err
		}
		if !query.matchesProfile(profile, proof) {
			return empty, dborderowner.ErrDenied
		}
		return proof, nil
	}
	return cnpgKindOrderObservations{
		server: func(ctx context.Context, profile dbordereffect.CNPGOrderPlanProfile, order dborderowner.EffectOrder, candidate dborderowner.QualificationOrder) (string, error) {
			if candidate.Closed || candidate.Frozen || candidate.Accepted.Key != order.Key ||
				candidate.Accepted.AttemptID != order.AttemptID || candidate.Accepted.DecisionID != order.DecisionID {
				return "", dborderowner.ErrDenied
			}
			proof, err := read(ctx, cnpgKindObserveServerTLS, profile, order)
			if err != nil {
				return "", err
			}
			if proof.OrderDigest != dbordereffect.CNPGQualificationOrderDigest(candidate) {
				return "", dborderowner.ErrDenied
			}
			return proof.ServerTLSSecretUID, nil
		},
		migration: func(ctx context.Context, profile dbordereffect.CNPGOrderPlanProfile, order dborderowner.EffectOrder) (dbordereffect.CNPGMigrationNativeObservation, error) {
			proof, err := read(ctx, cnpgKindObserveMigration, profile, order)
			if err != nil {
				return dbordereffect.CNPGMigrationNativeObservation{}, err
			}
			return *proof.MigrationObservation, nil
		},
	}, nil
}
