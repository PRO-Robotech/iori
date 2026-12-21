// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

var (
	ErrProjectionNotReady    = errors.New("Vault ACL projection has no applied revision")
	ErrProjectionPending     = errors.New("Vault ACL projection application is pending")
	ErrProjectionUnavailable = errors.New("Vault ACL projection journal unavailable")

	// ErrProjectionUnchanged certifies that the application issued no Vault mutations.
	ErrProjectionUnchanged = errors.New("Vault ACL projection application issued no mutation")
	// ErrProjectionSettledWithoutProof certifies that all issued Vault mutations
	// have a known terminal outcome, and exact read-back evidence is unavailable.
	ErrProjectionSettledWithoutProof = errors.New("Vault ACL projection application settled without proof")

	journalDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// projectionUnavailableError identifies a failed stage while preserving the
// availability classification without including a dependency error.
type projectionUnavailableError string

func (e projectionUnavailableError) Error() string { return string(e) }
func (projectionUnavailableError) Is(target error) bool {
	return target == ErrProjectionUnavailable
}

// ProjectionKey identifies the managed Vault Identity subject in one installation and profile.
type ProjectionKey struct {
	InstallationID string
	ProfileDigest  string
	SubjectID      string
}

func (key ProjectionKey) Valid() bool {
	kind, subject, ok := strings.Cut(key.SubjectID, ":")
	return ok && (kind == "user" || kind == "service_account") && jwsv1.ValidID(subject) &&
		jwsv1.ValidID(key.InstallationID) && journalDigestPattern.MatchString(key.ProfileDigest)
}

type Revision struct {
	Number int64
	Digest string
}

type postgresJournalReader struct {
	pool      *pgxpool.Pool
	authority store.WALAuthority
}

type PostgresReader struct{ postgresJournalReader }

type PostgresJournal struct{ postgresJournalReader }

func (j *postgresJournalReader) Close() { j.pool.Close() }

type application struct {
	revision Revision
	attempt  string
	approval store.WALApproval
}

// Apply confirms the pending revision before calling reconcile. The callback
// performs synchronous Vault effects and returns the independently read-back
// digest only after all effects have settled. It must not delegate asynchronous
// writes. An unknown outcome keeps the fence in place across process restarts.
// The two exact settlement sentinels close the fence with a disabled revision.
func (j *PostgresJournal) Apply(ctx context.Context, key ProjectionKey, digest string, reconcile func(context.Context) (string, error)) (Revision, error) {
	if j == nil || j.pool == nil || !key.Valid() || !journalDigestPattern.MatchString(digest) || reconcile == nil {
		return Revision{}, ErrProjectionUnavailable
	}
	app, err := j.beginApplication(ctx, key, digest)
	if err != nil {
		return Revision{}, err
	}
	observed, outcome := "", error(ErrProjectionUnchanged)
	if ctx.Err() == nil {
		observed, outcome = reconcile(ctx)
	}
	switch outcome {
	case ErrProjectionUnchanged, ErrProjectionSettledWithoutProof:
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		if err := j.finishApplication(cleanup, key, app, "disabled"); err != nil {
			return Revision{}, ErrProjectionUnavailable
		}
		return Revision{}, outcome
	case nil:
		if observed == digest {
			if err := j.finishApplication(ctx, key, app, "applied"); err == nil {
				return app.revision, nil
			}
		}
	}
	return Revision{}, ErrProjectionUnavailable
}

func (j *PostgresJournal) beginApplication(ctx context.Context, key ProjectionKey, digest string) (application, error) {
	id, err := uuid.NewRandom()
	if err != nil {
		return application{}, ErrProjectionUnavailable
	}
	app := application{attempt: id.String(), revision: Revision{Digest: digest}}
	err = store.WithWALApproval(ctx, j.pool, j.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, approval store.WALApproval) (bool, error) {
		const query = `SELECT iori_vault_projection.begin_application($1, $2, $3, $4, $5::text::uuid)`
		if err := tx.QueryRow(ctx, query, key.InstallationID, key.ProfileDigest, key.SubjectID, digest, app.attempt).Scan(&app.revision.Number); err != nil {
			return false, err
		}
		if app.revision.Number == 0 {
			return false, ErrProjectionPending
		}
		if app.revision.Number < 0 {
			return false, ErrProjectionUnavailable
		}
		app.approval = approval
		return true, nil
	})
	if errors.Is(err, ErrProjectionPending) {
		return application{}, ErrProjectionPending
	}
	if err != nil {
		return application{}, ErrProjectionUnavailable
	}
	return app, nil
}

func (j *PostgresJournal) finishApplication(ctx context.Context, key ProjectionKey, app application, state string) error {
	return store.WithWALApproval(ctx, j.pool, j.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, approval store.WALApproval) (bool, error) {
		if approval != app.approval {
			return false, ErrProjectionUnavailable
		}
		const query = `SELECT iori_vault_projection.finish_application($1, $2, $3, $4, $5::text::uuid, $6, $7)`
		var finished bool
		if err := tx.QueryRow(ctx, query, key.InstallationID, key.ProfileDigest, key.SubjectID,
			app.revision.Digest, app.attempt, app.revision.Number, state).Scan(&finished); err != nil {
			return false, err
		}
		if !finished {
			return false, ErrProjectionUnavailable
		}
		return true, nil
	})
}

// ReadApplied reads the current head. A disabled or pending head closes
// access even when older revisions still show successful applications.
func (j *postgresJournalReader) ReadApplied(ctx context.Context, key ProjectionKey) (Revision, error) {
	return j.readApplied(ctx, key, true)
}

// ReadAppliedWithoutLocalFlush confirms the exact head without emitting the
// nontransactional WAL marker used to advance an idle local flush boundary.
func (j *postgresJournalReader) ReadAppliedWithoutLocalFlush(ctx context.Context, key ProjectionKey) (Revision, error) {
	return j.readApplied(ctx, key, false)
}

func (j *postgresJournalReader) readApplied(ctx context.Context, key ProjectionKey, flushLocal bool) (Revision, error) {
	if j == nil || j.pool == nil || !key.Valid() {
		return Revision{}, ErrProjectionUnavailable
	}
	withWAL := store.WithWAL
	query := `SELECT revision, digest, false FROM iori_vault_projection.read_applied($1, $2, $3)`
	if flushLocal {
		withWAL = store.WithWALLocalFlush
		query = `SELECT revision, digest, pending FROM iori_vault_projection.read_head($1, $2, $3)`
	}
	var current Revision
	var pending bool
	err := withWAL(ctx, j.pool, j.authority, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		err := tx.QueryRow(ctx, query, key.InstallationID, key.ProfileDigest, key.SubjectID).Scan(&current.Number, &current.Digest, &pending)
		if errors.Is(err, pgx.ErrNoRows) {
			return true, nil
		}
		return true, err
	})
	if err != nil {
		return Revision{}, ErrProjectionUnavailable
	}
	if pending {
		if current != (Revision{}) {
			return Revision{}, ErrProjectionUnavailable
		}
		return Revision{}, errors.Join(ErrProjectionNotReady, ErrProjectionPending)
	}
	if current == (Revision{}) {
		return Revision{}, ErrProjectionNotReady
	}
	if current.Number <= 0 || !journalDigestPattern.MatchString(current.Digest) {
		return Revision{}, ErrProjectionUnavailable
	}
	return current, nil
}
