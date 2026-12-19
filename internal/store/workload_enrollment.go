// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	EnrollWorkloadIdentityRPC     = "kacho.cloud.iori.v1.ApplicationService.EnrollWorkloadIdentity"
	ResultWorkloadEnrolled        = "enrolled"
	workloadEnrollmentRuleVersion = 2
)

var (
	ErrWorkloadEnrollmentInvalid  = errors.New("invalid workload identity enrollment")
	ErrWorkloadEnrollmentConflict = errors.New("workload identity enrollment conflicts with the current binding")
)

// WorkloadEnrollment is the selected application-scoped credential metadata.
// It is a desired binding. A consumer must prove the live federation,
// workload, authorization and assignment before issuing a Vault effect.
type WorkloadEnrollment struct {
	Address                   Address
	ClusterID                 string
	ServiceAccountID          string
	ServiceAccountOperationID string // Kaname operation that created the service account.
	ClientID                  string
	KanameOperationID         string
	Audience                  string
	ExpiresAt                 time.Time
	NativeSourceVersion       time.Time
}

type WorkloadEnrollmentRequest struct {
	Enrollment WorkloadEnrollment
	// ExpectedClientID is empty only for the initial binding.
	ExpectedClientID            string
	Creator                     Creator
	OwnerAccountID              string
	Key, OperationID, RequestID string
}

// EnrollWorkloadIdentity appends the preflighted binding and its audited
// operation together. The caller must first check current authorization and
// validate the referenced Kaname operation under that caller's authority.
func (s *Store) EnrollWorkloadIdentity(ctx context.Context, request WorkloadEnrollmentRequest) (*Receipt, error) {
	if !request.valid() || !ids.IsValid(request.OperationID, "ior") || request.RequestID == "" {
		return nil, ErrWorkloadEnrollmentInvalid
	}
	enrollment := request.Enrollment
	address := enrollment.Address
	creator := request.Creator
	request.OwnerAccountID = receiptOwnerAccount(address, request.OwnerAccountID)
	var receipt *Receipt
	err := s.protected(ctx, address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		registration, err := lockRegistration(ctx, tx, ConfirmationRequest{Address: address, RPC: ConfirmApplicationRPC})
		if err != nil {
			return false, err
		}
		if err := request.checkRegistration(registration); err != nil {
			return false, err
		}
		receipt, err = findWorkloadEnrollmentReceipt(ctx, tx, request)
		if err != nil || receipt != nil {
			return receipt != nil, err
		}

		committedAt, err := databaseCommitTime(ctx, tx)
		if err != nil {
			return false, err
		}
		hash := request.digest()
		receipt = &Receipt{
			ID: request.OperationID, Key: request.Key, Address: address, OwnerAccountID: request.OwnerAccountID,
			SubjectID: creator.SubjectID, SubjectKind: creator.SubjectKind, ClientID: creator.ClientID,
			RPC: EnrollWorkloadIdentityRPC, Result: ResultWorkloadEnrolled, RequestHash: hash[:],
			RuleVersion: workloadEnrollmentRuleVersion, CommittedAt: committedAt,
		}
		if err := writeReceipt(ctx, tx, *receipt, request.RequestID, nil); err != nil {
			return false, err
		}
		const query = `SELECT iori.record_workload_enrollment($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`
		_, err = tx.Exec(ctx, query, address.AccountID, address.ProjectID, address.ApplicationID,
			enrollment.ClusterID, enrollment.ServiceAccountID, enrollment.ServiceAccountOperationID, enrollment.ClientID,
			enrollment.KanameOperationID, enrollment.Audience, enrollment.ExpiresAt.UTC(), enrollment.NativeSourceVersion.UTC(),
			request.ExpectedClientID, receipt.ID)
		return true, workloadEnrollmentWriteError(err)
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

// FindWorkloadEnrollmentReceipt supports exact replay after current IAM
// authorization. The original enrollment can be expired or superseded.
func (s *Store) FindWorkloadEnrollmentReceipt(ctx context.Context, request WorkloadEnrollmentRequest) (*Receipt, error) {
	if !request.valid() {
		return nil, ErrWorkloadEnrollmentInvalid
	}
	address := request.Enrollment.Address
	request.OwnerAccountID = receiptOwnerAccount(address, request.OwnerAccountID)
	var receipt *Receipt
	err := s.protected(ctx, address, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		registration, err := scanRegistration(tx.QueryRow(ctx, applicationRegistrationQuery, address.args()[:3]...))
		if err != nil {
			return false, err
		}
		if err := request.checkRegistration(registration); err != nil {
			return false, err
		}
		receipt, err = findWorkloadEnrollmentReceipt(ctx, tx, request)
		return receipt != nil, err
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

const workloadEnrollmentReadQuery = `SELECT b.service_account_id, b.service_account_operation_id, e.client_id, e.kaname_operation_id,
		e.audience, e.expires_at, e.native_source_version, e.operation_id
		FROM iori.workload_enrollments e
		JOIN iori.workload_enrollment_subjects b USING (account_id, project_id, application_id)
		JOIN iori.applications a USING (account_id, project_id, application_id)
		WHERE (e.account_id, e.project_id, e.application_id, e.cluster_id) = ($1, $2, $3, $4)
		  AND a.confirmed AND e.native_source_version = ` + applicationConfirmationVersion

// ReadWorkloadEnrollment returns the WAL-confirmed latest selection, including
// its expiry. An expired selection is still the CAS base for renewal.
func (s *Store) ReadWorkloadEnrollment(ctx context.Context, address Address, clusterID string) (*WorkloadEnrollment, error) {
	if !validWorkloadEnrollmentAddress(address, clusterID) {
		return nil, ErrWorkloadEnrollmentInvalid
	}
	enrollment, _, err := s.readWorkloadEnrollment(ctx, address, clusterID, workloadEnrollmentReadQuery+` ORDER BY e.generation DESC LIMIT 1`)
	return enrollment, err
}

// Any newer generation supersedes the receipt, regardless of its eligibility.
const ownedWorkloadEnrollmentReadQuery = workloadEnrollmentReadQuery + `
		  AND NOT EXISTS (
			SELECT 1 FROM iori.workload_enrollments AS newer
			WHERE (newer.account_id, newer.project_id, newer.application_id, newer.cluster_id) =
				(e.account_id, e.project_id, e.application_id, e.cluster_id)
			  AND newer.generation > e.generation
		  )
		  AND EXISTS (
			SELECT 1 FROM iori.operation_receipts AS r
			WHERE (r.account_id, r.project_id, r.application_id, r.environment_id, r.operation_id) =
				(e.account_id, e.project_id, e.application_id, e.environment_id, e.operation_id)
			  AND (r.subject_id, r.subject_kind, r.client_id) = ($5, $6, $7)
			  AND (r.subject_id, r.subject_kind, r.client_id) = (a.creator_id, a.creator_kind, a.creator_client_id)
			  AND r.rpc = $8 AND r.result = $9 AND r.audience = $10
		  )`

// ReadOwnedWorkloadEnrollment returns the current selection for the given Iori
// enrollment receipt and original human creator. The caller checks current IAM
// authorization before reading it.
func (s *Store) ReadOwnedWorkloadEnrollment(ctx context.Context, address Address, clusterID, operationID string, creator Creator) (*WorkloadEnrollment, error) {
	if !validWorkloadEnrollmentAddress(address, clusterID) || !ids.IsValid(operationID, "ior") || !validWorkloadEnrollmentCreator(creator) {
		return nil, nil
	}
	const query = ownedWorkloadEnrollmentReadQuery + ` AND e.operation_id = $11`
	enrollment, _, err := s.readWorkloadEnrollment(ctx, address, clusterID, query,
		creator.SubjectID, creator.SubjectKind, creator.ClientID, EnrollWorkloadIdentityRPC, ResultWorkloadEnrolled, PublicAudience, operationID)
	return enrollment, err
}

// ReadCurrentOwnedWorkloadEnrollment returns the unexpired current selection
// and its Iori receipt ID for the original human creator. The caller checks
// current IAM authorization before reading it.
func (s *Store) ReadCurrentOwnedWorkloadEnrollment(ctx context.Context, address Address, clusterID string, creator Creator) (*WorkloadEnrollment, string, error) {
	if !validWorkloadEnrollmentAddress(address, clusterID) || !validWorkloadEnrollmentCreator(creator) {
		return nil, "", nil
	}
	const query = ownedWorkloadEnrollmentReadQuery + ` AND e.expires_at > pg_catalog.clock_timestamp()`
	enrollment, operationID, err := s.readWorkloadEnrollment(ctx, address, clusterID, query,
		creator.SubjectID, creator.SubjectKind, creator.ClientID, EnrollWorkloadIdentityRPC, ResultWorkloadEnrolled, PublicAudience)
	if enrollment != nil && !time.Now().Before(enrollment.ExpiresAt) {
		return nil, "", nil
	}
	return enrollment, operationID, err
}

func (s *Store) readWorkloadEnrollment(ctx context.Context, address Address, clusterID, query string, args ...any) (*WorkloadEnrollment, string, error) {
	enrollment := &WorkloadEnrollment{Address: address, ClusterID: clusterID}
	var operationID string
	params := append([]any{address.AccountID, address.ProjectID, address.ApplicationID, clusterID}, args...)
	err := s.protected(ctx, address, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		err := tx.QueryRow(ctx, query, params...).Scan(
			&enrollment.ServiceAccountID, &enrollment.ServiceAccountOperationID, &enrollment.ClientID, &enrollment.KanameOperationID,
			&enrollment.Audience, &enrollment.ExpiresAt, &enrollment.NativeSourceVersion, &operationID)
		if errors.Is(err, pgx.ErrNoRows) {
			enrollment = nil
			return true, nil
		}
		if err != nil {
			return false, fmt.Errorf("read workload enrollment: %w", err)
		}
		if !ids.IsValid(operationID, "ior") || !enrollment.validKanameOperationIDs() {
			return false, errors.New("invalid workload enrollment operation IDs")
		}
		enrollment.ExpiresAt = enrollment.ExpiresAt.UTC()
		enrollment.NativeSourceVersion = enrollment.NativeSourceVersion.UTC()
		return true, nil
	})
	if err != nil {
		return nil, "", err
	}
	return enrollment, operationID, nil
}

func validWorkloadEnrollmentAddress(a Address, clusterID string) bool {
	return jwsv1.ValidID(clusterID) && ids.IsValid(a.AccountID, "acc") && jwsv1.ValidID(a.ProjectID) &&
		jwsv1.ValidApplicationID(a.ApplicationID) && a.EnvironmentID == ""
}

func validWorkloadEnrollmentCreator(creator Creator) bool {
	user, present := strings.CutPrefix(creator.SubjectID, "user:")
	return present && jwsv1.ValidID(user) && creator.SubjectKind == "user" && jwsv1.ValidID(creator.ClientID)
}

func (e WorkloadEnrollment) validKanameOperationIDs() bool {
	return ids.IsValid(e.ServiceAccountOperationID, "iop") && ids.IsValid(e.KanameOperationID, "iop") &&
		e.ServiceAccountOperationID != e.KanameOperationID
}

func (r WorkloadEnrollmentRequest) valid() bool {
	e := r.Enrollment
	return validWorkloadEnrollmentAddress(e.Address, e.ClusterID) &&
		ids.IsValid(e.ServiceAccountID, "sva") && ids.IsValid(e.ClientID, "soc") && e.validKanameOperationIDs() &&
		r.ExpectedClientID != e.ClientID && (r.ExpectedClientID == "" || ids.IsValid(r.ExpectedClientID, "soc")) &&
		len(e.Audience) <= 512 && workloaddelivery.ValidSubjectTokenAudience(e.Audience) &&
		registrationversion.Valid(e.NativeSourceVersion) && registrationversion.Valid(e.ExpiresAt) &&
		validWorkloadEnrollmentCreator(r.Creator) && r.Key != ""
}

func (r WorkloadEnrollmentRequest) checkRegistration(registration Registration) error {
	if registration.Address != r.Enrollment.Address || registration.Creator == nil || *registration.Creator != r.Creator {
		return ErrNotFound
	}
	if !registration.Confirmed || registration.NativeSourceVersion.IsZero() {
		return ErrRegistrationParentUnconfirmed
	}
	if !registration.NativeSourceVersion.Equal(r.Enrollment.NativeSourceVersion) {
		return ErrProofConflict
	}
	return nil
}

func (r WorkloadEnrollmentRequest) digest() [32]byte {
	e := r.Enrollment
	return sha256.Sum256([]byte(strings.Join([]string{"iori/workload-enrollment/v2",
		e.Address.AccountID, e.Address.ProjectID, e.Address.ApplicationID, e.ClusterID,
		e.ServiceAccountID, e.ServiceAccountOperationID, e.ClientID, e.KanameOperationID, e.Audience,
		registrationversion.Format(e.ExpiresAt), registrationversion.Format(e.NativeSourceVersion), r.ExpectedClientID,
	}, "\x00")))
}

func findWorkloadEnrollmentReceipt(ctx context.Context, tx pgx.Tx, request WorkloadEnrollmentRequest) (*Receipt, error) {
	receipt, err := findReceipt(ctx, tx, request.Enrollment.Address, request.Creator.SubjectID,
		request.Key, request.OwnerAccountID, EnrollWorkloadIdentityRPC)
	if err != nil || receipt == nil {
		return receipt, err
	}
	hash := request.digest()
	if receipt.RuleVersion != workloadEnrollmentRuleVersion || !bytes.Equal(receipt.RequestHash, hash[:]) {
		return nil, ErrIdempotencyConflict
	}
	if receipt.SubjectKind != request.Creator.SubjectKind || receipt.ClientID != request.Creator.ClientID {
		return nil, ErrNotFound
	}
	return receipt, nil
}

func workloadEnrollmentWriteError(err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.ConstraintName {
		case "workload_enrollment_expiry", "workload_enrollment_distinct_operations":
			return ErrWorkloadEnrollmentInvalid
		case "workload_enrollment_registration":
			return ErrProofConflict
		case "workload_enrollment_cas", "workload_enrollment_service_account_unique",
			"workload_enrollment_subject_match", "workload_enrollment_service_account_operation_unique",
			"workload_enrollment_client_unique", "workload_enrollment_issue_unique":
			return ErrWorkloadEnrollmentConflict
		}
	}
	return fmt.Errorf("record workload enrollment: %w", err)
}
