// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	ConfirmApplicationRPC  = "kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration"
	ConfirmEnvironmentRPC  = "kacho.cloud.iori.v1.EnvironmentService.ConfirmRegistration"
	ResultConfirmed        = "confirmed"
	ResultAlreadyConfirmed = "already_confirmed"
)

var (
	ErrProofConflict                 = errors.New("registration proof ID is already bound to different claims")
	ErrRegistrationParentUnconfirmed = errors.New("registration parent is not confirmed")
	errEnvironmentReservationSource  = errors.New("invalid environment reservation provenance")
)

// Registration contains immutable reservation metadata and the local confirmation flags.
type Registration struct {
	Address             Address
	CreatedAt           time.Time
	Creator             *Creator
	Confirmed           bool
	ParentConfirmed     bool
	NativeSourceVersion time.Time
}

// EnvironmentReservation identifies the immutable origin of an Environment reservation.
type EnvironmentReservation struct {
	RPC         string
	Creator     Creator
	CommittedAt time.Time
}

type ConfirmationRequest struct {
	Address                                                       Address
	RPC                                                           string
	SubjectID, SubjectKind, ClientID, Key, OperationID, RequestID string
	OwnerAccountID                                                string
	RequestHash                                                   []byte
	RuleVersion                                                   int64
	NativeSourceVersion                                           time.Time
}

// ProofBinding carries either a verified signed payload or the verified native
// registration version. The two forms are exclusive.
type ProofBinding struct {
	Issuer, Type, JTI   string
	PayloadDigest       [32]byte
	NativeSourceVersion time.Time
}

// GetRegistration resolves the exact reservation before authorization and proof verification.
func (s *Store) GetRegistration(ctx context.Context, rpc, resourceID string) (Registration, error) {
	switch rpc {
	case ConfirmApplicationRPC:
		const query = `SELECT account_id, project_id, application_id, ''::text, created_at, confirmed, true,
			creator_id, creator_kind, creator_client_id, (pg_catalog.to_jsonb(r)->>'native_source_version')::timestamptz
			FROM iori.locate_application($1) AS r`
		return scanRegistration(s.requestPool(ctx).QueryRow(ctx, query, resourceID))
	case ConfirmEnvironmentRPC:
		const query = `SELECT account_id, project_id, application_id, environment_id, created_at,
			confirmed, parent_confirmed, creator_id, creator_kind, creator_client_id,
			(pg_catalog.to_jsonb(r)->>'native_source_version')::timestamptz
			FROM iori.locate_environment_registration($1) AS r`
		return scanRegistration(s.requestPool(ctx).QueryRow(ctx, query, resourceID))
	default:
		return Registration{}, ErrNotFound
	}
}

// FindConfirmationReceipt finds an exact historical receipt in the current caller's scope.
func (s *Store) FindConfirmationReceipt(ctx context.Context, request ConfirmationRequest) (*Receipt, error) {
	if !request.validAddress() {
		return nil, ErrNotFound
	}
	if !request.validNativeVersion() {
		return nil, ErrProofConflict
	}
	request.OwnerAccountID = receiptOwnerAccount(request.Address, request.OwnerAccountID)
	var receipt *Receipt
	err := s.protected(ctx, request.Address, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		receipt, err = findConfirmationReceipt(ctx, tx, request)
		return receipt != nil, err
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

// ReadEnvironmentReservation retrieves the sole public reserve receipt for the exact Environment.
func (s *Store) ReadEnvironmentReservation(ctx context.Context, address Address) (EnvironmentReservation, error) {
	const query = `SELECT rpc, result, audience, subject_id, subject_kind, client_id, committed_at
		FROM iori.operation_receipts
		WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)
		AND rpc IN ($5, $6) LIMIT 2`
	var origin EnvironmentReservation
	err := s.protected(ctx, address, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		rows, err := tx.Query(ctx, query, append(address.args(), CreateApplicationRPC, CreateEnvironmentRPC)...)
		if err != nil {
			return false, fmt.Errorf("query environment reservation provenance: %w", err)
		}
		defer rows.Close()
		if !rows.Next() {
			if err := rows.Err(); err != nil {
				return false, err
			}
			return false, errEnvironmentReservationSource
		}
		var result, audience string
		if err := rows.Scan(&origin.RPC, &result, &audience, &origin.Creator.SubjectID, &origin.Creator.SubjectKind,
			&origin.Creator.ClientID, &origin.CommittedAt); err != nil {
			return false, fmt.Errorf("read environment reservation provenance: %w", err)
		}
		if rows.Next() || result != ResultReserved || audience != PublicAudience {
			return false, errEnvironmentReservationSource
		}
		return true, rows.Err()
	})
	if err != nil {
		return EnvironmentReservation{}, err
	}
	return origin, nil
}

// ConfirmRegistration serializes confirmation for the exact reservation. The caller must
// do external authorization and proof verification before entering the transaction. The
// callback runs under lock to reconcile that preflight with any receipt committed meanwhile.
func (s *Store) ConfirmRegistration(ctx context.Context, request ConfirmationRequest, decide func(Registration, *Receipt) (ProofBinding, error)) (*Receipt, error) {
	if !request.validAddress() {
		return nil, ErrNotFound
	}
	if !request.validNativeVersion() {
		return nil, ErrProofConflict
	}
	request.OwnerAccountID = receiptOwnerAccount(request.Address, request.OwnerAccountID)
	var receipt *Receipt
	err := s.protected(ctx, request.Address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		registration, err := lockRegistration(ctx, tx, request)
		if err != nil {
			return false, err
		}
		if !registration.ParentConfirmed {
			return false, ErrRegistrationParentUnconfirmed
		}
		if !request.NativeSourceVersion.IsZero() && !request.isNativeCreator(registration.Creator) {
			return false, ErrNotFound
		}
		existing, err := findConfirmationReceipt(ctx, tx, request)
		if err != nil {
			return false, err
		}
		if registration.Confirmed && !registration.NativeSourceVersion.Equal(request.NativeSourceVersion) {
			return false, ErrProofConflict
		}
		binding, err := decide(registration, existing)
		if err != nil {
			return false, err
		}
		if !binding.matchesVersion(request.NativeSourceVersion) {
			return false, ErrProofConflict
		}
		if existing != nil {
			receipt = existing
			return true, nil
		}
		receipt, err = saveConfirmation(ctx, tx, request, registration, binding)
		return true, err
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

func (r ConfirmationRequest) validAddress() bool {
	if r.Address.AccountID == "" || r.Address.ProjectID == "" || r.Address.ApplicationID == "" {
		return false
	}
	return (r.RPC == ConfirmApplicationRPC && r.Address.EnvironmentID == "") ||
		(r.RPC == ConfirmEnvironmentRPC && r.Address.EnvironmentID != "")
}

func (r ConfirmationRequest) validNativeVersion() bool {
	at := r.NativeSourceVersion.UTC()
	return at.IsZero() || (at.Year() >= 1 && at.Year() <= 9999 && at.Nanosecond()%1000 == 0)
}

func (r ConfirmationRequest) isNativeCreator(creator *Creator) bool {
	subject, ok := strings.CutPrefix(r.SubjectID, "user:")
	return ok && subject != "" && r.SubjectKind == "user" && creator != nil &&
		*creator == (Creator{SubjectID: r.SubjectID, SubjectKind: r.SubjectKind, ClientID: r.ClientID})
}

func (p ProofBinding) matchesVersion(version time.Time) bool {
	if !p.NativeSourceVersion.Equal(version) {
		return false
	}
	return version.IsZero() || (p.Issuer == "" && p.Type == "" && p.JTI == "" && p.PayloadDigest == [32]byte{})
}

func findConfirmationReceipt(ctx context.Context, tx pgx.Tx, request ConfirmationRequest) (*Receipt, error) {
	receipt, err := findReceipt(ctx, tx, request.Address, request.SubjectID, request.Key, request.OwnerAccountID, request.RPC)
	if err != nil || receipt == nil {
		return receipt, err
	}
	if receipt.SubjectKind != request.SubjectKind || receipt.RuleVersion != request.RuleVersion ||
		!bytes.Equal(receipt.RequestHash, request.RequestHash) {
		return nil, ErrIdempotencyConflict
	}
	const query = `SELECT (pg_catalog.to_jsonb(r)->>'native_source_version')::timestamptz
		FROM iori.operation_receipts AS r WHERE operation_id = $1`
	var version *time.Time
	if err := tx.QueryRow(ctx, query, receipt.ID).Scan(&version); err != nil {
		return nil, fmt.Errorf("read confirmation receipt version: %w", err)
	}
	if !versionOrZero(version).Equal(request.NativeSourceVersion) {
		return nil, ErrIdempotencyConflict
	}
	if version != nil && receipt.ClientID != request.ClientID {
		return nil, ErrNotFound
	}
	return receipt, nil
}

// The first confirmation receipt is the immutable version on a reservation.
// JSON field projection also reads legacy layouts that had no version column.
const firstConfirmationVersion = `SELECT (pg_catalog.to_jsonb(r)->>'native_source_version')::timestamptz
	FROM iori.operation_receipts AS r
	WHERE (r.account_id, r.project_id, r.application_id, r.environment_id) = `

const applicationConfirmationVersion = `(` + firstConfirmationVersion + `(a.account_id, a.project_id, a.application_id, '')
	AND r.rpc = '` + ConfirmApplicationRPC + `' AND r.result = 'confirmed')`

const environmentConfirmationVersion = `(` + firstConfirmationVersion + `(e.account_id, e.project_id, e.application_id, e.environment_id)
	AND r.rpc = '` + ConfirmEnvironmentRPC + `' AND r.result = 'confirmed')`

const applicationRegistrationQuery = `SELECT a.account_id, a.project_id, a.application_id, ''::text, a.created_at, a.confirmed, true,
		a.creator_id, a.creator_kind, a.creator_client_id, ` + applicationConfirmationVersion + `
		FROM iori.applications AS a WHERE (a.account_id, a.project_id, a.application_id) = ($1, $2, $3)`

func lockRegistration(ctx context.Context, tx pgx.Tx, request ConfirmationRequest) (Registration, error) {
	lookup := applicationRegistrationQuery
	lock := `SELECT 1 FROM iori.lock_application($1, $2, $3)`
	args := request.Address.args()[:3]
	if request.RPC == ConfirmEnvironmentRPC {
		lookup = `SELECT e.account_id, e.project_id, e.application_id, e.environment_id, e.created_at,
			e.confirmed, a.confirmed, e.creator_id, e.creator_kind, e.creator_client_id, ` + environmentConfirmationVersion + `
			FROM iori.environments AS e JOIN iori.applications AS a USING (account_id, project_id, application_id)
			WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) = ($1, $2, $3, $4)`
		lock = `SELECT 1 FROM iori.lock_environment($1, $2, $3, $4)`
		args = request.Address.args()
	}
	var locked int
	err := tx.QueryRow(ctx, lock, args...).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return Registration{}, ErrNotFound
	}
	if err != nil {
		return Registration{}, fmt.Errorf("lock registration: %w", err)
	}
	return scanRegistration(tx.QueryRow(ctx, lookup, args...))
}

func scanRegistration(row pgx.Row) (Registration, error) {
	var registration Registration
	var creator creatorColumns
	var version *time.Time
	a := &registration.Address
	err := row.Scan(&a.AccountID, &a.ProjectID, &a.ApplicationID, &a.EnvironmentID, &registration.CreatedAt,
		&registration.Confirmed, &registration.ParentConfirmed, &creator.id, &creator.kind, &creator.clientID, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return Registration{}, ErrNotFound
	}
	if err != nil {
		return Registration{}, fmt.Errorf("read registration metadata: %w", err)
	}
	registration.CreatedAt = registration.CreatedAt.UTC()
	registration.Creator = creator.value()
	registration.NativeSourceVersion = versionOrZero(version)
	return registration, nil
}

func versionOrZero(version *time.Time) time.Time {
	if version == nil {
		return time.Time{}
	}
	return version.UTC()
}

func saveConfirmation(ctx context.Context, tx pgx.Tx, request ConfirmationRequest, registration Registration, binding ProofBinding) (*Receipt, error) {
	committedAt, err := databaseCommitTime(ctx, tx)
	if err != nil {
		return nil, err
	}
	result := ResultConfirmed
	if registration.Confirmed {
		result = ResultAlreadyConfirmed
	}
	receipt := Receipt{
		ID: request.OperationID, Key: request.Key, SubjectID: request.SubjectID, SubjectKind: request.SubjectKind,
		ClientID: request.ClientID, RPC: request.RPC, Result: result, Address: request.Address,
		RequestHash: request.RequestHash, RuleVersion: request.RuleVersion, CommittedAt: committedAt,
		OwnerAccountID: request.OwnerAccountID,
	}
	if binding.NativeSourceVersion.IsZero() {
		err = writeReceipt(ctx, tx, receipt, request.RequestID, &binding)
	} else {
		err = writeNativeConfirmation(ctx, tx, receipt, request.RequestID, binding.NativeSourceVersion.UTC())
	}
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23514" {
			switch pgErr.ConstraintName {
			case "registration_proof_binding", "registration_native_version_binding":
				return nil, ErrProofConflict
			case "registration_native_creator":
				return nil, ErrNotFound
			}
		}
		return nil, err
	}
	return &receipt, nil
}

func writeNativeConfirmation(ctx context.Context, tx pgx.Tx, receipt Receipt, requestID string, version time.Time) error {
	const query = `SELECT iori.write_native_registration_confirmation(
		$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`
	if _, err := tx.Exec(ctx, query, append(receipt.Address.args(), receipt.ID, receipt.Key,
		receipt.SubjectID, receipt.SubjectKind, receipt.ClientID, receipt.RPC, receipt.RequestHash,
		receipt.RuleVersion, receipt.CommittedAt, receipt.Result, receipt.OwnerAccountID, version, requestID)...); err != nil {
		return fmt.Errorf("write native registration confirmation: %w", err)
	}
	return nil
}
