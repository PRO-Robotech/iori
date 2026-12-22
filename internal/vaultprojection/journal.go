// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"crypto/sha256"
	"encoding/json"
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

// ApplicationJournal is the API-side boundary for the ACL writer. The public
// attempt is an idempotency key, not a database capability. The transaction's
// approved WAL identity never leaves the API.
type ApplicationJournal interface {
	AppliedJournal
	ReserveProjection(context.Context, ProjectionKey, string, uuid.UUID) (Revision, error)
	SettleProjection(context.Context, ProjectionKey, Revision, uuid.UUID, bool) error
}

func (j *PostgresJournal) Apply(ctx context.Context, key ProjectionKey, digest string, reconcile func(context.Context) (string, error)) (Revision, error) {
	return applyReserved(ctx, j, key, digest, reconcile)
}

func applyReserved(ctx context.Context, j ApplicationJournal, key ProjectionKey, digest string, reconcile func(context.Context) (string, error)) (Revision, error) {
	if ctx.Err() != nil || j == nil || !key.Valid() || !journalDigestPattern.MatchString(digest) || reconcile == nil {
		return Revision{}, ErrProjectionUnavailable
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return Revision{}, ErrProjectionUnavailable
	}
	revision, err := j.ReserveProjection(ctx, key, digest, id)
	if err != nil {
		return Revision{}, err
	}
	if revision.Number <= 0 || revision.Digest != digest {
		return Revision{}, ErrProjectionUnavailable
	}
	observed, outcome := "", error(ErrProjectionUnchanged)
	if ctx.Err() == nil {
		observed, outcome = reconcile(ctx)
	}
	switch outcome {
	case ErrProjectionUnchanged, ErrProjectionSettledWithoutProof:
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		if err := j.SettleProjection(cleanup, key, revision, id, false); err != nil {
			return Revision{}, ErrProjectionUnavailable
		}
		return Revision{}, outcome
	case nil:
		if observed == digest && j.SettleProjection(ctx, key, revision, id, true) == nil {
			return revision, nil
		}
	}
	return Revision{}, ErrProjectionUnavailable
}

// Bind the UUID stored by PostgreSQL to the exact admitted transaction. An API
// replica can resolve a retry without any per-process state. Changing the
// approval (including its SQL scope) cannot settle a previous primary's attempt.
func projectionAttempt(id uuid.UUID, a store.WALApproval) string {
	raw, _ := json.Marshal(struct {
		Request  uuid.UUID
		Approval store.WALApproval
		Scope    store.WALScope
	}{id, a, a.Scope})
	sum := sha256.Sum256(raw)
	var attempt uuid.UUID
	copy(attempt[:], sum[:])
	attempt[6] = attempt[6]&0x0f | 0x40
	attempt[8] = attempt[8]&0x3f | 0x80
	return attempt.String()
}

func validProjectionAttempt(key ProjectionKey, digest string, id uuid.UUID) bool {
	return key.Valid() && journalDigestPattern.MatchString(digest) && id.Version() == 4 && id.Variant() == uuid.RFC4122
}

func (j *PostgresJournal) ReserveProjection(ctx context.Context, key ProjectionKey, digest string, id uuid.UUID) (Revision, error) {
	if j == nil || j.pool == nil || !validProjectionAttempt(key, digest, id) {
		return Revision{}, ErrProjectionUnavailable
	}
	revision := Revision{Digest: digest}
	err := store.WithWALApproval(ctx, j.pool, j.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, approval store.WALApproval) (bool, error) {
		const query = `SELECT iori_vault_projection.begin_application($1, $2, $3, $4, $5::text::uuid)`
		if err := tx.QueryRow(ctx, query, key.InstallationID, key.ProfileDigest, key.SubjectID, digest, projectionAttempt(id, approval)).Scan(&revision.Number); err != nil {
			return false, err
		}
		if revision.Number == 0 {
			return false, ErrProjectionPending
		}
		if revision.Number < 0 {
			return false, ErrProjectionUnavailable
		}
		return true, nil
	})
	if errors.Is(err, ErrProjectionPending) {
		return Revision{}, ErrProjectionPending
	}
	if err != nil {
		return Revision{}, ErrProjectionUnavailable
	}
	return revision, nil
}

func (j *PostgresJournal) SettleProjection(ctx context.Context, key ProjectionKey, revision Revision, id uuid.UUID, applied bool) error {
	if j == nil || j.pool == nil || revision.Number <= 0 || !validProjectionAttempt(key, revision.Digest, id) {
		return ErrProjectionUnavailable
	}
	state := "disabled"
	if applied {
		state = "applied"
	}
	err := store.WithWALApproval(ctx, j.pool, j.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, approval store.WALApproval) (bool, error) {
		const query = `SELECT iori_vault_projection.finish_application($1, $2, $3, $4, $5::text::uuid, $6, $7)`
		var finished bool
		if err := tx.QueryRow(ctx, query, key.InstallationID, key.ProfileDigest, key.SubjectID, revision.Digest, projectionAttempt(id, approval), revision.Number, state).Scan(&finished); err != nil {
			return false, err
		}
		if !finished {
			return false, ErrProjectionUnavailable
		}
		return true, nil
	})
	if err != nil {
		return ErrProjectionUnavailable
	}
	return nil
}

// ReadApplied reads the current head. Pending or disabled revisions close access.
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
