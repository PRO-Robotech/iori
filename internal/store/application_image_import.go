// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	ErrImageImportConflict  = errors.New("the image digest is already associated with a different import source")
	ErrImageImportClaimLost = errors.New("the image import claim is stale")
	imagePublisherUID       = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
)

type ImageImportIntent struct {
	Installation string
	Address      Address
	Digest       string
	Source       string
}

type ImageImportPermit struct {
	ID, Subject, TokenID         string
	Expires, RegistrationVersion time.Time
}

type ImageImportClaim struct {
	Intent      ImageImportIntent
	Permit      ImageImportPermit
	ID          string
	State       string
	RequestedBy string
	Until       time.Time
	AccountUID  string
	JobUID      string
}

type ImageImportProgress struct {
	State      string
	AccountUID string
	JobUID     string
}

// RequestImageImport records a verified request or refreshes the permit for the
// same immutable intent. No bearer is stored. Success requires confirmed WAL.
func (s *Store) RequestImageImport(ctx context.Context, intent ImageImportIntent, permit ImageImportPermit) (string, error) {
	ctx = withWALOperation(ctx, "request_application_image_import")
	const upsert = `
		INSERT INTO iori.application_image_imports AS current
		    (installation_id, account_id, project_id, application_id, digest, source, requested_by,
		     permit_id, permit_subject, permit_token_id, permit_until, registration_version, state, next_attempt)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $7, $9,
		        LEAST($10, clock_timestamp() + interval '5 minutes'), $11, 'pending', clock_timestamp())
		ON CONFLICT (installation_id, account_id, application_id, digest) DO UPDATE
		    SET permit_id = excluded.permit_id, permit_subject = excluded.permit_subject,
		        permit_token_id = excluded.permit_token_id, permit_until = excluded.permit_until,
		        registration_version = excluded.registration_version,
		        next_attempt = LEAST(current.next_attempt, clock_timestamp())
		WHERE current.state = 'pending'
		  AND current.project_id = excluded.project_id AND current.source = excluded.source
		RETURNING state`
	const lookup = `
		SELECT state, project_id, source FROM iori.application_image_imports
		WHERE installation_id = $1 AND account_id = $2 AND application_id = $3 AND digest = $4`
	var state string
	err := withWALApproval(ctx, s.requestPool(ctx), s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, _ WALApproval) (bool, error) {
		err := tx.QueryRow(ctx, upsert, intent.Installation, intent.Address.AccountID, intent.Address.ProjectID,
			intent.Address.ApplicationID, intent.Digest, intent.Source, permit.Subject, permit.ID, permit.TokenID,
			permit.Expires, permit.RegistrationVersion).Scan(&state)
		if !errors.Is(err, pgx.ErrNoRows) {
			return true, err
		}
		var project, source string
		err = tx.QueryRow(ctx, lookup, intent.Installation, intent.Address.AccountID,
			intent.Address.ApplicationID, intent.Digest).Scan(&state, &project, &source)
		if err == nil && (project != intent.Address.ProjectID || source != intent.Source) {
			return false, ErrImageImportConflict
		}
		return true, err
	}, walConfirmation{flushLocal: true})
	if err != nil {
		return "", err
	}
	return state, nil
}

// ClaimImageImports gives a bounded batch to one publisher and keeps one order
// per application active until its shared Zot identity has been cleaned up.
func (s *Store) ClaimImageImports(ctx context.Context, installation, claimID string) ([]ImageImportClaim, error) {
	ctx = withWALOperation(ctx, "claim_application_image_imports")
	const availableQuery = `SELECT EXISTS (
		SELECT 1 FROM iori.application_image_imports work
		WHERE work.installation_id = $1 AND work.next_attempt <= clock_timestamp()
		  AND (work.claim_until IS NULL OR work.claim_until <= clock_timestamp())
		  AND (work.owns_publisher_account OR NOT EXISTS (
			SELECT 1 FROM iori.application_image_imports owner
			WHERE owner.installation_id = work.installation_id AND owner.account_id = work.account_id
			  AND owner.application_id = work.application_id AND owner.owns_publisher_account)))`
	var available bool
	if err := s.requestPool(ctx).QueryRow(ctx, availableQuery, installation).Scan(&available); err != nil || !available {
		return nil, err
	}
	const acquire = `SELECT pg_catalog.pg_advisory_xact_lock(
		pg_catalog.hashtextextended('iori:image-imports:' || $1, 0))`
	const claim = `WITH selected AS MATERIALIZED (
		SELECT DISTINCT ON (work.account_id, work.application_id)
		       work.account_id, work.application_id, work.digest, work.next_attempt
		FROM iori.application_image_imports work
		WHERE work.installation_id = $1 AND work.next_attempt <= clock_timestamp()
		  AND (work.claim_until IS NULL OR work.claim_until <= clock_timestamp())
		  AND (work.owns_publisher_account OR NOT EXISTS (
			SELECT 1 FROM iori.application_image_imports owner
			WHERE owner.installation_id = work.installation_id AND owner.account_id = work.account_id
			  AND owner.application_id = work.application_id AND owner.owns_publisher_account))
		ORDER BY work.account_id, work.application_id, work.next_attempt, work.digest
	), due AS (
		SELECT * FROM selected ORDER BY next_attempt, account_id, application_id LIMIT 8
	)
	UPDATE iori.application_image_imports AS work
	SET claim_id = $2, claim_until = clock_timestamp() + interval '24 seconds', owns_publisher_account = true
	FROM due WHERE work.installation_id = $1 AND work.account_id = due.account_id
	  AND work.application_id = due.application_id AND work.digest = due.digest
	RETURNING ` + importClaimColumns

	var claims []ImageImportClaim
	err := withWALApproval(ctx, s.requestPool(ctx), s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, _ WALApproval) (bool, error) {
		// Serializing batch selection across API replicas leaves the partial
		// unique index as a second guard for the shared application account.
		if _, err := tx.Exec(ctx, acquire, installation); err != nil {
			return false, err
		}
		rows, err := tx.Query(ctx, claim, installation, claimID)
		if err != nil {
			return false, err
		}
		defer rows.Close()
		for rows.Next() {
			item, err := scanImageImportClaim(rows, installation, claimID)
			if err != nil {
				return false, err
			}
			claims = append(claims, item)
		}
		return len(claims) != 0, rows.Err()
	}, walConfirmation{flushLocal: true})
	if err != nil {
		return nil, err
	}
	return claims, nil
}

const importClaimColumns = `work.account_id, work.project_id, work.application_id, work.digest,
	work.source, work.requested_by, work.state, work.claim_until, work.permit_id, work.permit_subject,
	work.permit_token_id, work.permit_until, work.registration_version,
	COALESCE(work.publisher_account_uid, ''), COALESCE(work.publisher_job_uid, '')`

func scanImageImportClaim(row pgx.Row, installation, claimID string) (ImageImportClaim, error) {
	item := ImageImportClaim{Intent: ImageImportIntent{Installation: installation}, ID: claimID}
	intent, permit := &item.Intent, &item.Permit
	err := row.Scan(&intent.Address.AccountID, &intent.Address.ProjectID, &intent.Address.ApplicationID,
		&intent.Digest, &intent.Source, &item.RequestedBy, &item.State, &item.Until, &permit.ID, &permit.Subject,
		&permit.TokenID, &permit.Expires, &permit.RegistrationVersion, &item.AccountUID, &item.JobUID)
	item.Until = item.Until.UTC()
	return item, err
}

// ReadImageImportClaim independently confirms the precise live claim and its
// current admission material against the WAL boundary of this read.
func (s *Store) ReadImageImportClaim(ctx context.Context, installation string, address Address, digest, claimID string) (ImageImportClaim, error) {
	ctx = withWALOperation(ctx, "read_application_image_import_claim")
	const query = `SELECT ` + importClaimColumns + `
	FROM iori.application_image_imports work
	WHERE work.installation_id = $1 AND work.account_id = $2 AND work.project_id = $3
	  AND work.application_id = $4 AND work.digest = $5 AND work.claim_id = $6
	  AND work.owns_publisher_account AND work.claim_until > clock_timestamp()`
	var item ImageImportClaim
	err := withWALApproval(ctx, s.requestPool(ctx), s.authority, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx, _ WALApproval) (bool, error) {
		var err error
		item, err = scanImageImportClaim(tx.QueryRow(ctx, query, installation, address.AccountID, address.ProjectID, address.ApplicationID, digest, claimID),
			installation, claimID)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, ErrImageImportClaimLost
		}
		return true, err
	}, walConfirmation{flushLocal: true})
	if err != nil {
		return ImageImportClaim{}, err
	}
	return item, nil
}

// FinishImageImport persists the Job and ServiceAccount identities before
// cleanup can release the application. Only the current claimant can advance it.
func (s *Store) FinishImageImport(ctx context.Context, work ImageImportClaim, progress ImageImportProgress) error {
	ctx = withWALOperation(ctx, "finish_application_image_import")
	const scope = ` WHERE installation_id = $1 AND account_id = $2 AND application_id = $3 AND digest = $4
		AND claim_id = $5 AND claim_until > clock_timestamp() AND owns_publisher_account`
	intent := work.Intent
	args := []any{intent.Installation, intent.Address.AccountID, intent.Address.ApplicationID, intent.Digest, work.ID}
	var query string
	switch progress.State {
	case "running", "published", "failed":
		if !imagePublisherUID.MatchString(progress.AccountUID) || !imagePublisherUID.MatchString(progress.JobUID) {
			return errors.New("invalid image publisher receipt identities")
		}
		query = `UPDATE iori.application_image_imports
		SET state = $6, publisher_account_uid = $7, publisher_job_uid = $8,
		    claim_id = NULL, claim_until = NULL, permit_token_id = '',
		    next_attempt = clock_timestamp() + interval '1 second'` + scope + `
		AND state IN ('pending', 'running')
		AND (publisher_account_uid IS NULL OR publisher_account_uid = $7)
		AND (publisher_job_uid IS NULL OR publisher_job_uid = $8)`
		args = append(args, progress.State, progress.AccountUID, progress.JobUID)
	case "retry":
		query = `UPDATE iori.application_image_imports
		SET claim_id = NULL, claim_until = NULL, next_attempt = clock_timestamp() + interval '1 second'` + scope
	case "parked":
		// Do not lose a new authorized request which refreshed a pending
		// order while the previous claim was being cleaned up.
		query = `UPDATE iori.application_image_imports
		SET claim_id = NULL, claim_until = NULL, owns_publisher_account = false,
		    permit_token_id = CASE WHEN permit_id = $6 THEN '' ELSE permit_token_id END,
		    next_attempt = CASE WHEN permit_id = $6 THEN NULL ELSE clock_timestamp() END` + scope + `
		AND state = 'pending' AND publisher_job_uid IS NULL`
		args = append(args, work.Permit.ID)
	case "cleaned":
		query = `UPDATE iori.application_image_imports
		SET claim_id = NULL, claim_until = NULL, owns_publisher_account = false, next_attempt = NULL` + scope + `
		AND state IN ('published', 'failed') AND publisher_account_uid = $6 AND publisher_job_uid = $7`
		args = append(args, work.AccountUID, work.JobUID)
	default:
		return errors.New("invalid application image import progress")
	}
	return withWALApproval(ctx, s.requestPool(ctx), s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, _ WALApproval) (bool, error) {
		tag, err := tx.Exec(ctx, query, args...)
		if err != nil {
			return false, err
		}
		if tag.RowsAffected() != 1 {
			return false, ErrImageImportClaimLost
		}
		return true, nil
	}, walConfirmation{flushLocal: true})
}
