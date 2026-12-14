// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	ReportAssignmentBarrierRPC = "kacho.cloud.iori.v1.InternalControllerService.ReportAssignmentBarrier"
	ResultActivated            = "activated"
)

var (
	ErrBarrierMismatch         = errors.New("barrier does not match the current assignment")
	ErrBarrierEvidenceInvalid  = errors.New("barrier evidence is invalid")
	ErrTrustedBuildOwnerFences = errors.New("trusted-build owner fence evidence is unavailable")
)

type BarrierRequest struct {
	Receipt                        Receipt
	RequestID, ControllerSubjectID string
	Generation, ExpectedRevision   int64
	TargetsDigest                  string
	ObservedAt                     time.Time
	Evidence                       []BarrierEvidence
	// TransitionInstallationID identifies the configured installation whose
	// verifier authenticated a complete trusted-build transition barrier.
	TransitionInstallationID string
	TransitionBundleDigest   string
}

// BarrierEvidence contains a proof verified by the service for this barrier.
// The signed input is archived in the activation row, outside runtime read grants.
type BarrierEvidence struct {
	Kind             string    `json:"kind"`
	TargetID         string    `json:"target_id"`
	Mechanism        string    `json:"mechanism"`
	EvidenceRef      string    `json:"evidence_ref"`
	Issuer           string    `json:"issuer"`
	KeyID            string    `json:"key_id"`
	JTI              string    `json:"jti"`
	Attestation      string    `json:"attestation"`
	ProofType        string    `json:"proof_type,omitempty"`
	TransitionDigest string    `json:"transition_digest,omitempty"`
	ClaimsDigest     [32]byte  `json:"-"`
	IssuedAt         time.Time `json:"-"`
	ExpiresAt        time.Time `json:"-"`
}

type barrierEvidenceRecord struct {
	BarrierEvidence
	ClaimsDigest string `json:"claims_digest"`
	IssuedEpoch  int64  `json:"issued_epoch"`
	ExpiresEpoch int64  `json:"expires_epoch"`
}

type transitionBarrierEvidence struct {
	InstallationID string                  `json:"transition_installation_id"`
	BundleDigest   string                  `json:"transition_bundle_digest"`
	Proofs         []barrierEvidenceRecord `json:"proofs"`
}

// CheckBarrierVerifierRole checks the report login's transition proof authority.
// The same check can be used on a pool or on each replacement connection.
func CheckBarrierVerifierRole(ctx context.Context, db dbQueryRower, required bool) error {
	query := `SELECT NOT EXISTS (
		SELECT FROM pg_catalog.pg_roles AS r WHERE r.rolname = 'iori_barrier_verifier'
			AND pg_catalog.pg_has_role(session_user, r.oid, 'MEMBER')
	)`
	if required {
		query = `SELECT iori.is_barrier_verifier()`
	}
	var allowed bool
	if err := db.QueryRow(ctx, query).Scan(&allowed); err != nil {
		return fmt.Errorf("check PostgreSQL barrier verifier role: %w", err)
	}
	if !allowed {
		if required {
			return errors.New("controller report login requires isolated PostgreSQL barrier verifier membership")
		}
		return errors.New("PostgreSQL runtime login has barrier verifier membership")
	}
	return nil
}

// FindBarrierReceipt recovers an exact receipt while the reporting controller
// still owns the generation. A new matching key is bound before returning.
func (s *Store) FindBarrierReceipt(ctx context.Context, request BarrierRequest) (*Receipt, error) {
	request.Receipt.OwnerAccountID = receiptOwnerAccount(request.Receipt.Address, request.Receipt.OwnerAccountID)
	var receipt *Receipt
	err := s.protected(ctx, request.Receipt.Address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		var err error
		receipt, err = replayBarrierReceipt(ctx, tx, request)
		return receipt != nil, err
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

// ActivateAssignment atomically records the verified proofs, activation, original
// receipt, and audit event. The replay check and the guarded transition share
// the parent/environment lock with assignment changes and declaration writes.
func (s *Store) ActivateAssignment(ctx context.Context, request BarrierRequest) (*Receipt, error) {
	intent := request.Receipt
	archive := make([]barrierEvidenceRecord, len(request.Evidence))
	for index, proof := range request.Evidence {
		archive[index] = barrierEvidenceRecord{
			BarrierEvidence: proof, ClaimsDigest: hex.EncodeToString(proof.ClaimsDigest[:]),
			IssuedEpoch: proof.IssuedAt.Unix(), ExpiresEpoch: proof.ExpiresAt.Unix(),
		}
	}
	var verifiedProofs any = archive
	if request.TransitionInstallationID != "" {
		verifiedProofs = transitionBarrierEvidence{InstallationID: request.TransitionInstallationID,
			BundleDigest: request.TransitionBundleDigest, Proofs: archive}
	}
	const activate = `SELECT iori.activate_assignment_barrier($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`
	args := append(intent.Address.args(), request.ControllerSubjectID, request.Generation, request.ExpectedRevision,
		request.TargetsDigest, request.ObservedAt.Unix(), request.ObservedAt.Nanosecond(), verifiedProofs,
		intent.ID, intent.SubjectID, intent.ClientID, receiptOwnerAccount(intent.Address, intent.OwnerAccountID),
		intent.Key, intent.RequestHash, intent.RuleVersion, request.RequestID)
	var receipt *Receipt
	err := s.protected(ctx, intent.Address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		var operationID string
		if err := tx.QueryRow(ctx, activate, args...).Scan(&operationID); err != nil {
			return false, barrierStoreError(err)
		}
		var err error
		receipt, err = readAcceptedBarrierReceipt(ctx, tx, intent.Address, operationID)
		return receipt != nil, err
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

// GetBarrierReceipt reads a private receipt only for the current active
// generation and its original, still-assigned controller.
func (s *Store) GetBarrierReceipt(ctx context.Context, address Address, operationID, rawControllerSubjectID, ownerAccountID string) (*Receipt, error) {
	const guard = ` AND r.audience = $7 AND r.subject_kind = 'service_account'
		AND r.subject_id = 'service_account:' || $8 AND r.owner_account_id = $9
		AND EXISTS (
			SELECT 1 FROM iori.assignment_heads AS h
			JOIN iori.environments AS e USING (account_id, project_id, application_id, environment_id)
			JOIN iori.applications AS a USING (account_id, project_id, application_id)
			WHERE (h.account_id, h.project_id, h.application_id, h.environment_id) = ($1, $2, $3, $4)
			AND h.controller_subject_id = $8 AND h.active_generation = h.latest_generation
			AND h.active_generation = r.barrier_generation AND e.confirmed AND a.confirmed)`
	args := append(address.args(), operationID, ReportAssignmentBarrierRPC, PrivateAudience,
		rawControllerSubjectID, receiptOwnerAccount(address, ownerAccountID))
	var receipt *Receipt
	err := s.protected(ctx, address, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		receipt, err = readBarrierReceipt(ctx, tx, guard, args...)
		return receipt != nil, err
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

func replayBarrierReceipt(ctx context.Context, tx pgx.Tx, request BarrierRequest) (*Receipt, error) {
	intent := request.Receipt
	const replay = `SELECT iori.replay_assignment_barrier($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`
	args := append(intent.Address.args(), request.ControllerSubjectID, request.Generation,
		intent.SubjectID, intent.OwnerAccountID, intent.Key, intent.RequestHash, intent.RuleVersion)
	var operationID *string
	if err := tx.QueryRow(ctx, replay, args...).Scan(&operationID); err != nil {
		return nil, barrierStoreError(err)
	}
	if operationID == nil {
		return nil, nil
	}
	return readAcceptedBarrierReceipt(ctx, tx, intent.Address, *operationID)
}

func readAcceptedBarrierReceipt(ctx context.Context, tx pgx.Tx, address Address, operationID string) (*Receipt, error) {
	receipt, err := readBarrierReceipt(ctx, tx, "", append(address.args(), operationID, ReportAssignmentBarrierRPC)...)
	if err == nil && receipt == nil {
		return nil, errors.New("accepted barrier operation has no receipt")
	}
	return receipt, err
}

func readBarrierReceipt(ctx context.Context, tx pgx.Tx, guard string, args ...any) (*Receipt, error) {
	query := `SELECT ` + receiptProjection(ReportAssignmentBarrierRPC) + ` FROM iori.operation_receipts AS r
		WHERE (r.account_id, r.project_id, r.application_id, r.environment_id) = ($1, $2, $3, $4)
		AND r.operation_id = $5 AND r.rpc = $6` + guard
	return scanReceiptForRPC(tx.QueryRow(ctx, query, args...), ReportAssignmentBarrierRPC)
}

func barrierStoreError(err error) error {
	var dbErr *pgconn.PgError
	if errors.As(err, &dbErr) && dbErr.Code == "23514" {
		switch dbErr.ConstraintName {
		case "barrier_current_controller":
			return ErrNotFound
		case "barrier_current_prerequisites", "trusted_build_transition_basis":
			return ErrBarrierMismatch
		case "trusted_build_owner_fences_required":
			return ErrTrustedBuildOwnerFences
		case "barrier_evidence_valid":
			return ErrBarrierEvidenceInvalid
		case "barrier_receipt_key":
			return ErrIdempotencyConflict
		}
	}
	return fmt.Errorf("apply assignment barrier: %w", err)
}
