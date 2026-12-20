// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var ErrImageImportConflict = errors.New("the image digest is already associated with a different import source")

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
	Intent ImageImportIntent
	Permit ImageImportPermit
	ID     string
	State  string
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
		        LEAST($10, clock_timestamp() + interval '4 seconds'), $11, 'pending', clock_timestamp())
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

// ClaimImageImports grants a bounded batch to a single worker per intent.
// Another API replica can recover claims after expiry.
func (s *Store) ClaimImageImports(ctx context.Context, installation, claimID string) ([]ImageImportClaim, error) {
	ctx = withWALOperation(ctx, "claim_application_image_imports")
	const due = `FROM iori.application_image_imports
		WHERE installation_id = $1 AND next_attempt <= clock_timestamp()
		  AND (claim_until IS NULL OR claim_until <= clock_timestamp())`
	var available bool
	if err := s.requestPool(ctx).QueryRow(ctx, "SELECT EXISTS (SELECT 1 "+due+")", installation).Scan(&available); err != nil || !available {
		return nil, err
	}
	const claim = `WITH due AS MATERIALIZED (
		SELECT account_id, application_id, digest ` + due + `
		ORDER BY next_attempt, account_id, application_id, digest LIMIT 8 FOR UPDATE SKIP LOCKED
	)
	UPDATE iori.application_image_imports AS work
	SET claim_id = $2, claim_until = clock_timestamp() + interval '12 seconds'
	FROM due WHERE work.installation_id = $1 AND work.account_id = due.account_id
	  AND work.application_id = due.application_id AND work.digest = due.digest
	RETURNING work.account_id, work.project_id, work.application_id, work.digest,
	          work.source, work.state, work.permit_id, work.permit_subject, work.permit_token_id,
	          work.permit_until, work.registration_version`
	var claims []ImageImportClaim
	err := withWALApproval(ctx, s.requestPool(ctx), s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, _ WALApproval) (bool, error) {
		rows, err := tx.Query(ctx, claim, installation, claimID)
		if err != nil {
			return false, err
		}
		defer rows.Close()
		for rows.Next() {
			item := ImageImportClaim{Intent: ImageImportIntent{Installation: installation}, ID: claimID}
			intent, permit := &item.Intent, &item.Permit
			if err := rows.Scan(&intent.Address.AccountID, &intent.Address.ProjectID, &intent.Address.ApplicationID,
				&intent.Digest, &intent.Source, &item.State, &permit.ID, &permit.Subject, &permit.TokenID, &permit.Expires,
				&permit.RegistrationVersion); err != nil {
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

// FinishImageImport records observed state and releases only the same claim.
// A newer authenticated retry takes precedence over parking a stale permit.
func (s *Store) FinishImageImport(ctx context.Context, work ImageImportClaim, state string, park bool) error {
	ctx = withWALOperation(ctx, "finish_application_image_import")
	if state != "pending" && state != "running" && state != "published" && state != "failed" {
		return errors.New("invalid application image import state")
	}
	const finish = `
		UPDATE iori.application_image_imports
		SET state = $6, claim_id = NULL, claim_until = NULL,
		    permit_token_id = CASE WHEN $6 <> 'pending' OR ($7 AND permit_id = $8) THEN '' ELSE permit_token_id END,
		    next_attempt = CASE
		        WHEN $6 IN ('published', 'failed') THEN NULL
		        WHEN permit_id <> $8 THEN clock_timestamp()
		        WHEN $7 THEN NULL ELSE clock_timestamp() + interval '1 second'
		    END
		WHERE installation_id = $1 AND account_id = $2 AND application_id = $3 AND digest = $4
		  AND claim_id = $5 AND claim_until > clock_timestamp()`
	intent := work.Intent
	return withWALApproval(ctx, s.requestPool(ctx), s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, _ WALApproval) (bool, error) {
		tag, err := tx.Exec(ctx, finish, intent.Installation, intent.Address.AccountID, intent.Address.ApplicationID,
			intent.Digest, work.ID, state, park, work.Permit.ID)
		return tag.RowsAffected() == 1, err
	}, walConfirmation{flushLocal: true})
}
