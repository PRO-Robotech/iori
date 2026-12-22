// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"strings"
	"sync"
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
	errReservationConflict   = fmt.Errorf("%w: ACL reservation changed", ErrProjectionUnavailable)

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

type writerIdentity struct {
	DatabaseOID, LoginOID uint32
}

type PostgresJournal struct {
	postgresJournalReader
	writer writerIdentity
	unused reservationCancellations
}

func (j *postgresJournalReader) Close() { j.pool.Close() }

// ApplicationJournal is the API-side boundary for the ACL writer. The public
// attempt is an idempotency key, not a database capability. The transaction's
// approved WAL identity never leaves the API.
type ApplicationJournal interface {
	AppliedJournal
	ReserveProjection(context.Context, ProjectionKey, string, uuid.UUID) (Revision, error)
	StartProjection(context.Context, ProjectionKey, Revision, uuid.UUID) error
	cancelUnused(context.Context, ProjectionKey, Revision, uuid.UUID) error
	SettleProjection(context.Context, ProjectionKey, Revision, uuid.UUID, bool) error
}

func (j *PostgresJournal) Apply(ctx context.Context, key ProjectionKey, digest string, check func(context.Context) bool, reconcile func(context.Context) (string, error)) (Revision, error) {
	return j.unused.applyReserved(ctx, j, key, digest, check, reconcile)
}

// Keep a cancellation only when the native callback was never entered.
// A failover can outlast the cleanup timeout. The same controller retries on
// its next pass, without a new worker, a timer or any token on disk.
type reservationCancellations struct {
	mu      sync.Mutex
	pending map[ProjectionKey]map[uuid.UUID]Revision
}

func (u *reservationCancellations) keep(key ProjectionKey, nonce uuid.UUID, revision Revision) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.pending == nil {
		u.pending = make(map[ProjectionKey]map[uuid.UUID]Revision)
	}
	if u.pending[key] == nil {
		u.pending[key] = make(map[uuid.UUID]Revision)
	}
	u.pending[key][nonce] = revision
}

func (u *reservationCancellations) retry(ctx context.Context, j ApplicationJournal, key ProjectionKey) error {
	u.mu.Lock()
	pending := maps.Clone(u.pending[key])
	u.mu.Unlock()
	for nonce, revision := range pending {
		if err := j.cancelUnused(ctx, key, revision, nonce); err != nil && err != errReservationConflict {
			return ErrProjectionUnavailable
		}
		u.mu.Lock()
		delete(u.pending[key], nonce)
		if len(u.pending[key]) == 0 {
			delete(u.pending, key)
		}
		u.mu.Unlock()
	}
	return nil
}

func (u *reservationCancellations) applyReserved(ctx context.Context, j ApplicationJournal, key ProjectionKey, digest string, check func(context.Context) bool, reconcile func(context.Context) (string, error)) (Revision, error) {
	if ctx.Err() != nil || j == nil || !key.Valid() || !journalDigestPattern.MatchString(digest) || check == nil || reconcile == nil {
		return Revision{}, ErrProjectionUnavailable
	}
	if err := u.retry(ctx, j, key); err != nil {
		return Revision{}, err
	}
	// Only the caller which has not dispatched its effect holds the nonce.
	// Reserve and start carry its public identifier. A lost start response
	// can be cancelled even when confirmation failed over to a new primary.
	nonce, err := uuid.NewRandom()
	if err != nil {
		return Revision{}, ErrProjectionUnavailable
	}
	id := digestUUID(nonce[:])
	revision, err := j.ReserveProjection(ctx, key, digest, id)
	if err != nil {
		return Revision{}, err
	}
	if revision.Number <= 0 || revision.Digest != digest {
		return Revision{}, ErrProjectionUnavailable
	}
	cancelUnused := func(outcome error) (Revision, error) {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		if err := j.cancelUnused(cleanup, key, revision, nonce); err != nil {
			if err == errReservationConflict {
				if outcome == ErrProjectionPending {
					return Revision{}, outcome
				}
				return Revision{}, errReservationConflict
			}
			u.keep(key, nonce, revision)
			return Revision{}, ErrProjectionUnavailable
		}
		return Revision{}, outcome
	}
	if ctx.Err() != nil || !check(ctx) || ctx.Err() != nil {
		return cancelUnused(ErrProjectionUnchanged)
	}
	if err := j.StartProjection(ctx, key, revision, id); err != nil {
		if err == ErrProjectionPending {
			return cancelUnused(ErrProjectionPending)
		}
		return cancelUnused(ErrProjectionUnavailable)
	}
	if ctx.Err() != nil {
		return cancelUnused(ErrProjectionUnchanged)
	}
	nonce = uuid.Nil
	observed, outcome := reconcile(ctx)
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
func (j *PostgresJournal) projectionAttempt(id uuid.UUID, a store.WALApproval) string {
	raw, _ := json.Marshal(struct {
		Request  uuid.UUID
		Approval store.WALApproval
		Scope    store.WALScope
		Writer   writerIdentity
	}{id, a, a.Scope, j.writer})
	return digestUUID(raw).String()
}

// The writer's OIDs come from each admitted SQL connection, including when
// the WAL service provides a cluster-wide approval. Only cancellation can
// cross a generation change within this same system, database and login.
func (j *PostgresJournal) cancellationID(id uuid.UUID, a store.WALApproval) string {
	raw, _ := json.Marshal(struct {
		Cancel uuid.UUID
		System string
		Scope  store.WALScope
		Writer writerIdentity
	}{id, a.Primary.SystemIdentifier, a.Scope, j.writer})
	return digestUUID(raw).String()
}

func digestUUID(raw []byte) uuid.UUID {
	sum := sha256.Sum256(raw)
	var attempt uuid.UUID
	copy(attempt[:], sum[:])
	attempt[6] = attempt[6]&0x0f | 0x40
	attempt[8] = attempt[8]&0x3f | 0x80
	return attempt
}

func validProjectionAttempt(key ProjectionKey, digest string, id uuid.UUID) bool {
	return key.Valid() && journalDigestPattern.MatchString(digest) && id.Version() == 4 && id.Variant() == uuid.RFC4122
}

func (j *PostgresJournal) ReserveProjection(ctx context.Context, key ProjectionKey, digest string, id uuid.UUID) (Revision, error) {
	return j.beginProjection(ctx, key, Revision{Digest: digest}, id)
}

// StartProjection confirms exclusive permission to run the native operation.
// The reservation alone never grants permission to dispatch an effect.
func (j *PostgresJournal) StartProjection(ctx context.Context, key ProjectionKey, revision Revision, id uuid.UUID) error {
	if revision.Number <= 0 {
		return ErrProjectionUnavailable
	}
	_, err := j.beginProjection(ctx, key, revision, id)
	return err
}

func (j *PostgresJournal) beginProjection(ctx context.Context, key ProjectionKey, requested Revision, id uuid.UUID) (Revision, error) {
	if j == nil || j.pool == nil || !validProjectionAttempt(key, requested.Digest, id) {
		return Revision{}, ErrProjectionUnavailable
	}
	revision := Revision{Digest: requested.Digest}
	err := store.WithWALApproval(ctx, j.pool, j.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, approval store.WALApproval) (bool, error) {
		const query = `SELECT iori_vault_projection.begin_application($1, $2, $3, $4, $5::text::uuid, $6, $7::text::uuid)`
		if err := tx.QueryRow(ctx, query, key.InstallationID, key.ProfileDigest, key.SubjectID, requested.Digest,
			j.projectionAttempt(id, approval), requested.Number, j.cancellationID(id, approval)).Scan(&revision.Number); err != nil {
			return false, err
		}
		if revision.Number == 0 {
			return false, ErrProjectionPending
		}
		if revision.Number < 0 || (requested.Number != 0 && revision.Number != requested.Number) {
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
	state := "disabled"
	if applied {
		state = "applied"
	}
	return j.finishProjection(ctx, key, revision, id, state)
}

func (j *PostgresJournal) cancelUnused(ctx context.Context, key ProjectionKey, revision Revision, nonce uuid.UUID) error {
	if !validProjectionAttempt(key, revision.Digest, nonce) {
		return ErrProjectionUnavailable
	}
	return j.finishProjection(ctx, key, revision, digestUUID(nonce[:]), "cancel")
}

func (j *PostgresJournal) finishProjection(ctx context.Context, key ProjectionKey, revision Revision, id uuid.UUID, state string) error {
	if j == nil || j.pool == nil || revision.Number <= 0 || !validProjectionAttempt(key, revision.Digest, id) {
		return ErrProjectionUnavailable
	}
	var finished bool
	err := store.WithWALApproval(ctx, j.pool, j.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, approval store.WALApproval) (bool, error) {
		const query = `SELECT iori_vault_projection.finish_application($1, $2, $3, $4, $5::text::uuid, $6, $7)`
		attempt := j.projectionAttempt(id, approval)
		if state == "cancel" {
			attempt = j.cancellationID(id, approval)
		}
		if err := tx.QueryRow(ctx, query, key.InstallationID, key.ProfileDigest, key.SubjectID, revision.Digest, attempt, revision.Number, state).Scan(&finished); err != nil {
			return false, err
		}
		return true, nil
	})
	if err != nil {
		return ErrProjectionUnavailable
	}
	if !finished {
		if state == "cancel" {
			return errReservationConflict
		}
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
