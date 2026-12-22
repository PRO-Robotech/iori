// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

const sessionStorageTimeout = 2 * time.Second

// The API owns the installed writable pool and its lifecycle. Opening session
// storage performs no schema changes and creates no additional pool.
type postgresSessionStorage struct {
	*sessionPostgres
	keys *sessionKeys
}

type sessionPostgres struct {
	pool  *pgxpool.Pool
	wal   store.WALAuthority
	scope [sha256.Size]byte
}

type opaqueSession struct {
	row    sessionRow
	sealed []byte
	now    time.Time
}

var _ sessionPersistence = (*postgresSessionStorage)(nil)

// PostgresSessionBinding identifies one enrolled Kaname OAuth client in an
// Iori installation. The main and Vault handlers use separate bindings.
type PostgresSessionBinding struct {
	InstallationID string
	Issuer         string
	Audience       string
	ClientID       string
}

// NewPostgresSessionStore shares sessions across replicas of one login handler.
// The caller supplies the installed Iori writer pool and a dedicated key ring.
func NewPostgresSessionStore(pool *pgxpool.Pool, wal store.WALAuthority, config SessionConfig, binding PostgresSessionBinding, activeKey string, secrets map[string][]byte) (*SessionStore, error) {
	keys, err := newSessionKeys(activeKey, secrets)
	if err != nil {
		return nil, err
	}
	storage, err := newPostgresSessionStorage(pool, wal, sessionScope{
		InstallationID: binding.InstallationID, Configuration: config,
		Issuer: binding.Issuer, Audience: binding.Audience, ClientID: binding.ClientID,
	}, keys)
	if err != nil {
		return nil, err
	}
	store, err := newSessionStore(config, storage)
	if err != nil {
		return nil, err
	}
	store.binding = &binding
	return store, nil
}

// PruneExpired deletes a bounded batch of expired state from the selected store.
// A serving API can schedule it on its normal process lifecycle.
func (s *SessionStore) PruneExpired(ctx context.Context) (int64, error) {
	return s.storage.pruneExpired(ctx)
}

func newPostgresSessionStorage(pool *pgxpool.Pool, wal store.WALAuthority, scope sessionScope, keys *sessionKeys) (*postgresSessionStorage, error) {
	if keys == nil || keys.ciphers[keys.active] == nil {
		return nil, errors.New("durable CLI sessions require a key ring")
	}
	digest, err := scope.digest()
	if err != nil {
		return nil, err
	}
	database, err := newSessionPostgres(pool, wal, digest)
	if err != nil {
		return nil, err
	}
	return &postgresSessionStorage{sessionPostgres: database, keys: keys}, nil
}

func newSessionPostgres(pool *pgxpool.Pool, wal store.WALAuthority, scope [sha256.Size]byte) (*sessionPostgres, error) {
	login, err := store.RequireDatabaseContract(wal, store.ContractCLILogin)
	if pool == nil || err != nil {
		return nil, errors.New("durable sessions require the installed database pool and WAL authority")
	}
	return &sessionPostgres{pool: pool, wal: login, scope: scope}, nil
}

func (p *postgresSessionStorage) create(ctx context.Context, peer netip.Addr, build func(time.Time) (*session, error)) (storedSession, error) {
	if !peer.IsValid() || peer.Zone() != "" || build == nil {
		return storedSession{}, ErrInvalidSessionRequest
	}
	ctx, cancel := context.WithTimeout(ctx, sessionStorageTimeout)
	defer cancel()
	var created storedSession
	var result error
	err := p.scopedTransaction(ctx, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		var err error
		created, err = p.createSession(ctx, tx, peer, build)
		if errors.Is(err, ErrSessionRateLimited) {
			// A rate denial can still close a prior revision viewer.
			result = err
			return true, nil
		}
		return err == nil, err
	})
	if err != nil {
		return storedSession{}, ErrSessionUnavailable
	}
	return created, result
}

func (p *sessionPostgres) scopedTransaction(ctx context.Context, mode pgx.TxAccessMode, apply func(pgx.Tx) (bool, error)) error {
	// The OAuth ceremony is installation-scoped before a user is authenticated.
	// A session requires both WAL admission and the current CLI grant.
	return store.WithWALLocalFlush(ctx, p.pool, p.wal, pgx.ReadCommitted, mode, func(tx pgx.Tx) (bool, error) {
		if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('iori.cli_login_scope', $1, true)`, hex.EncodeToString(p.scope[:])); err != nil {
			return false, ErrSessionUnavailable
		}
		return apply(tx)
	})
}

func (p *postgresSessionStorage) createSession(ctx context.Context, tx pgx.Tx, peer netip.Addr, build func(time.Time) (*session, error)) (storedSession, error) {
	peerHash, readablePeers := p.keys.peerDigests(p.scope, peer)
	quota, err := p.lockCreationQuota(ctx, tx, peerHash, readablePeers)
	if err != nil {
		return storedSession{}, err
	}
	entry, err := build(quota.now)
	if err != nil {
		return storedSession{}, err
	}
	row, err := describeSession(entry, 1)
	if err != nil || !row.expires.After(quota.now) || row.expires.After(quota.now.Add(sessionLifetime)) {
		return storedSession{}, ErrSessionUnavailable
	}
	if err := p.reserveCreation(ctx, tx, quota, row); err != nil {
		return storedSession{}, err
	}
	sealed, err := p.keys.seal(p.scope, row, entry)
	if err != nil {
		return storedSession{}, err
	}
	if err := p.insertSession(ctx, tx, quota, row, sealed); err != nil {
		return storedSession{}, err
	}
	return storedSession{entry: entry, version: row.version, now: quota.now}, nil
}

type sessionCreationQuota struct {
	now           time.Time
	peer          []byte
	total, source creationWindow
	peerCount     int
}

func (p *sessionPostgres) lockCreationQuota(ctx context.Context, tx pgx.Tx, peerHash []byte, readablePeers [][]byte) (sessionCreationQuota, error) {
	// The empty peer is this scope's global window. Initialize and lock it before
	// counting live rows or spending either quota, including on other replicas.
	const initWindow = `INSERT INTO iori.cli_login_windows (scope, peer_hash, ends_at, hits)
		VALUES ($1, ''::bytea, TIMESTAMPTZ 'epoch', 0) ON CONFLICT DO NOTHING`
	if _, err := tx.Exec(ctx, initWindow, p.scope[:]); err != nil {
		return sessionCreationQuota{}, ErrSessionUnavailable
	}
	global := []byte{}
	total, err := p.readWindow(ctx, tx, global)
	if err != nil {
		return sessionCreationQuota{}, ErrSessionUnavailable
	}
	now, err := sessionDatabaseTime(ctx, tx)
	if err != nil {
		return sessionCreationQuota{}, err
	}
	source, err := p.readWindow(ctx, tx, peerHash)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return sessionCreationQuota{}, ErrSessionUnavailable
	}
	total, source = total.current(now), source.current(now)
	const peerUsage = `SELECT coalesce(sum(hits), 0) FROM iori.cli_login_windows WHERE scope = $1 AND peer_hash = ANY($2::bytea[]) AND ends_at > $3`
	var peerCount int
	if err := tx.QueryRow(ctx, peerUsage, p.scope[:], readablePeers, now).Scan(&peerCount); err != nil {
		return sessionCreationQuota{}, ErrSessionUnavailable
	}
	return sessionCreationQuota{now: now, peer: peerHash, total: total, source: source, peerCount: peerCount}, nil
}

func (p *sessionPostgres) reserveCreation(ctx context.Context, tx pgx.Tx, quota sessionCreationQuota, row sessionRow) error {
	if row.revision != nil {
		// Starting again closes this browser's prior revision ceremony, including
		// when the new attempt exceeds quota. An old exchange cannot finalize.
		const replace = `DELETE FROM iori.cli_login_sessions WHERE scope = $1 AND revision_browser_hash = $2 AND session_hash <> $3`
		if _, err := tx.Exec(ctx, replace, p.scope[:], row.revision, row.id); err != nil {
			return ErrSessionUnavailable
		}
	}
	limited := quota.total.count >= maxCreateTotal || quota.peerCount >= maxCreatePerPeer
	if !limited {
		const count = `SELECT count(*) FROM iori.cli_login_sessions WHERE scope = $1 AND expires_at > $2`
		var active int
		if err := tx.QueryRow(ctx, count, p.scope[:], quota.now).Scan(&active); err != nil {
			return ErrSessionUnavailable
		}
		limited = active >= maxLiveSessions
	}
	if limited {
		return ErrSessionRateLimited
	}
	return nil
}

func (p *sessionPostgres) insertSession(ctx context.Context, tx pgx.Tx, quota sessionCreationQuota, row sessionRow, sealed []byte) error {
	const insert = `INSERT INTO iori.cli_login_sessions
		(scope, session_hash, oauth_state_hash, revision_browser_hash, expires_at, version, sealed)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`
	if _, err := tx.Exec(ctx, insert, p.scope[:], row.id, row.oauth, row.revision, row.expires, row.version, sealed); err != nil {
		return ErrSessionUnavailable
	}
	if err := p.spendWindow(ctx, tx, []byte{}, quota.total); err != nil {
		return ErrSessionUnavailable
	}
	if err := p.spendWindow(ctx, tx, quota.peer, quota.source); err != nil {
		return ErrSessionUnavailable
	}
	return nil
}

func (p *sessionPostgres) readWindow(ctx context.Context, tx pgx.Tx, peer []byte) (creationWindow, error) {
	const query = `SELECT ends_at, hits FROM iori.cli_login_windows WHERE scope = $1 AND peer_hash = $2 FOR UPDATE`
	var window creationWindow
	err := tx.QueryRow(ctx, query, p.scope[:], peer).Scan(&window.until, &window.count)
	return window, err
}

func (p *sessionPostgres) spendWindow(ctx context.Context, tx pgx.Tx, peer []byte, current creationWindow) error {
	const query = `INSERT INTO iori.cli_login_windows (scope, peer_hash, ends_at, hits) VALUES ($1, $2, $3, $4)
		ON CONFLICT (scope, peer_hash) DO UPDATE SET ends_at = excluded.ends_at, hits = excluded.hits`
	_, err := tx.Exec(ctx, query, p.scope[:], peer, current.until, current.count+1)
	return err
}

type sessionQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func sessionDatabaseTime(ctx context.Context, query sessionQueryer) (time.Time, error) {
	var now time.Time
	if err := query.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return time.Time{}, ErrSessionUnavailable
	}
	return now.UTC(), nil
}

func (p *postgresSessionStorage) read(ctx context.Context, lookup sessionLookup) (storedSession, error) {
	ctx, cancel := context.WithTimeout(ctx, sessionStorageTimeout)
	defer cancel()
	var current storedSession
	var missing bool
	err := p.scopedTransaction(ctx, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		current, err = p.readWith(ctx, tx, lookup, false)
		if errors.Is(err, ErrSessionNotFound) {
			missing = true
			return false, nil
		}
		return err == nil, err
	})
	if err != nil {
		return storedSession{}, ErrSessionUnavailable
	}
	if missing {
		return storedSession{}, ErrSessionNotFound
	}
	return current, nil
}

func (p *postgresSessionStorage) readWith(ctx context.Context, query sessionQueryer, lookup sessionLookup, lock bool) (storedSession, error) {
	if !isSessionToken(lookup.token) {
		return storedSession{}, ErrSessionNotFound
	}
	opaque, err := p.readOpaque(ctx, query, lookup.index, sessionLookupDigest(lookup.index, lookup.token), lock)
	if err != nil {
		return storedSession{}, err
	}
	entry, err := p.keys.open(p.scope, opaque.row, opaque.sealed)
	if err != nil {
		return storedSession{}, err
	}
	return storedSession{entry: entry, version: opaque.row.version, now: opaque.now}, nil
}

func (p *sessionPostgres) readOpaque(ctx context.Context, query sessionQueryer, index sessionIndex, digest []byte, lock bool) (opaqueSession, error) {
	columns := [...]string{"session_hash", "oauth_state_hash", "revision_browser_hash"}
	if index >= sessionIndex(len(columns)) || len(digest) != sha256.Size {
		return opaqueSession{}, ErrSessionNotFound
	}
	statement := `SELECT session_hash, oauth_state_hash, revision_browser_hash, expires_at, version, sealed, pg_catalog.clock_timestamp()
		FROM iori.cli_login_sessions WHERE scope = $1 AND ` + columns[index] + ` = $2`
	if lock {
		statement += ` FOR UPDATE`
	}
	var record opaqueSession
	err := query.QueryRow(ctx, statement, p.scope[:], digest).
		Scan(&record.row.id, &record.row.oauth, &record.row.revision, &record.row.expires, &record.row.version, &record.sealed, &record.now)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !record.row.expires.After(record.now)) {
		return opaqueSession{}, ErrSessionNotFound
	}
	if err != nil {
		return opaqueSession{}, ErrSessionUnavailable
	}
	record.now = record.now.UTC()
	return record, nil
}

func (p *postgresSessionStorage) change(ctx context.Context, lookup sessionLookup, expected int64,
	apply func(*session, time.Time) (sessionChange, error),
) (int64, error) {
	if apply == nil || expected < 0 {
		return 0, ErrInvalidSessionRequest
	}
	ctx, cancel := context.WithTimeout(ctx, sessionStorageTimeout)
	defer cancel()
	var version int64
	var result error
	err := p.scopedTransaction(ctx, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		current, err := p.readWith(ctx, tx, lookup, true)
		if errors.Is(err, ErrSessionNotFound) || err == nil && expected != 0 && current.version != expected {
			result = ErrSessionNotFound
			return false, nil
		}
		if err != nil {
			return false, err
		}
		now, err := sessionDatabaseTime(ctx, tx)
		if err != nil {
			return false, err
		}
		if !current.entry.deadline().After(now) {
			result = ErrSessionNotFound
			return false, nil
		}
		id := current.entry.id
		var change sessionChange
		change, result = apply(current.entry, now)
		if current.entry.id != id {
			return false, ErrSessionUnavailable
		}
		version, err = p.persistChange(ctx, tx, change, current, now)
		return err == nil, err
	})
	if err != nil {
		return 0, ErrSessionUnavailable
	}
	return version, result
}

func (p *postgresSessionStorage) persistChange(ctx context.Context, tx pgx.Tx, change sessionChange, current storedSession, now time.Time) (int64, error) {
	switch change {
	case sessionUnchanged:
		return current.version, nil
	case sessionDelete:
		return 0, p.deleteSession(ctx, tx, sessionLookupDigest(sessionByID, current.entry.id), current.version)
	case sessionWrite:
		if current.version == math.MaxInt64 {
			return 0, ErrSessionUnavailable
		}
		row, err := describeSession(current.entry, current.version+1)
		if err != nil || !row.expires.After(now) || row.expires.After(now.Add(revisionSessionLifetime)) {
			return 0, ErrSessionUnavailable
		}
		sealed, err := p.keys.seal(p.scope, row, current.entry)
		if err != nil {
			return 0, err
		}
		return row.version, p.updateSession(ctx, tx, current.version, row, sealed)
	default:
		return 0, ErrSessionUnavailable
	}
}

func (p *sessionPostgres) deleteSession(ctx context.Context, tx pgx.Tx, id []byte, version int64) error {
	const remove = `DELETE FROM iori.cli_login_sessions WHERE scope = $1 AND session_hash = $2 AND version = $3`
	deleted, err := tx.Exec(ctx, remove, p.scope[:], id, version)
	if err != nil || deleted.RowsAffected() != 1 {
		return ErrSessionUnavailable
	}
	return nil
}

func (p *sessionPostgres) updateSession(ctx context.Context, tx pgx.Tx, expected int64, row sessionRow, sealed []byte) error {
	const update = `UPDATE iori.cli_login_sessions SET oauth_state_hash = $4, revision_browser_hash = $5,
		expires_at = $6, version = $7, sealed = $8 WHERE scope = $1 AND session_hash = $2 AND version = $3`
	updated, err := tx.Exec(ctx, update, p.scope[:], row.id, expected, row.oauth, row.revision, row.expires, row.version, sealed)
	if err != nil || updated.RowsAffected() != 1 {
		return ErrSessionUnavailable
	}
	return nil
}

// Each pass removes at most one batch of expired sessions and peer quota rows.
// The API can run it periodically on every replica. Locked rows are left for a
// later pass, and expired rows are never returned by read, even before pruning.
func (p *postgresSessionStorage) pruneExpired(ctx context.Context) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, sessionStorageTimeout)
	defer cancel()
	var pruned int64
	err := p.scopedTransaction(ctx, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		err := tx.QueryRow(ctx, `SELECT iori.prune_cli_login()`).Scan(&pruned)
		return err == nil, err
	})
	if err != nil {
		return 0, ErrSessionUnavailable
	}
	return pruned, nil
}
