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
	pool  *pgxpool.Pool
	wal   store.WALAuthority
	scope [sha256.Size]byte
	keys  *sessionKeys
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
	login, err := store.RequireDatabaseContract(wal, store.ContractCLILogin)
	if pool == nil || err != nil || keys == nil || keys.ciphers[keys.active] == nil {
		return nil, errors.New("durable CLI sessions require the installed database pool, WAL authority and key ring")
	}
	digest, err := scope.digest()
	if err != nil {
		return nil, err
	}
	return &postgresSessionStorage{pool: pool, wal: login, scope: digest, keys: keys}, nil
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

func (p *postgresSessionStorage) scopedTransaction(ctx context.Context, mode pgx.TxAccessMode, apply func(pgx.Tx) (bool, error)) error {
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
	// The empty peer is this scope's global window. Initialize and lock it before
	// counting live rows or spending either quota, including on other replicas.
	const initWindow = `INSERT INTO iori.cli_login_windows (scope, peer_hash, ends_at, hits)
		VALUES ($1, ''::bytea, TIMESTAMPTZ 'epoch', 0) ON CONFLICT DO NOTHING`
	if _, err := tx.Exec(ctx, initWindow, p.scope[:]); err != nil {
		return storedSession{}, ErrSessionUnavailable
	}
	global := []byte{}
	total, err := p.readWindow(ctx, tx, global)
	if err != nil {
		return storedSession{}, ErrSessionUnavailable
	}
	now, err := sessionDatabaseTime(ctx, tx)
	if err != nil {
		return storedSession{}, err
	}
	peerHash, readablePeers := p.keys.peerDigests(p.scope, peer)
	source, err := p.readWindow(ctx, tx, peerHash)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return storedSession{}, ErrSessionUnavailable
	}
	total, source = total.current(now), source.current(now)
	const peerUsage = `SELECT coalesce(sum(hits), 0) FROM iori.cli_login_windows WHERE scope = $1 AND peer_hash = ANY($2::bytea[]) AND ends_at > $3`
	var peerCount int
	if err := tx.QueryRow(ctx, peerUsage, p.scope[:], readablePeers, now).Scan(&peerCount); err != nil {
		return storedSession{}, ErrSessionUnavailable
	}
	entry, err := build(now)
	if err != nil {
		return storedSession{}, err
	}
	row, err := describeSession(entry, 1)
	if err != nil || !row.expires.After(now) || row.expires.After(now.Add(sessionLifetime)) {
		return storedSession{}, ErrSessionUnavailable
	}
	if row.revision != nil {
		// Starting again closes this browser's prior revision ceremony, including
		// when the new attempt exceeds quota. An old exchange cannot finalize.
		const replace = `DELETE FROM iori.cli_login_sessions WHERE scope = $1 AND revision_browser_hash = $2`
		if _, err := tx.Exec(ctx, replace, p.scope[:], row.revision); err != nil {
			return storedSession{}, ErrSessionUnavailable
		}
	}
	limited := total.count >= maxCreateTotal || peerCount >= maxCreatePerPeer
	if !limited {
		const count = `SELECT count(*) FROM iori.cli_login_sessions WHERE scope = $1 AND expires_at > $2`
		var active int
		if err := tx.QueryRow(ctx, count, p.scope[:], now).Scan(&active); err != nil {
			return storedSession{}, ErrSessionUnavailable
		}
		limited = active >= maxLiveSessions
	}
	if limited {
		return storedSession{}, ErrSessionRateLimited
	}
	sealed, err := p.keys.seal(p.scope, row, entry)
	if err != nil {
		return storedSession{}, err
	}
	const insert = `INSERT INTO iori.cli_login_sessions
		(scope, session_hash, oauth_state_hash, revision_browser_hash, expires_at, version, sealed)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`
	if _, err := tx.Exec(ctx, insert, p.scope[:], row.id, row.oauth, row.revision, row.expires, row.version, sealed); err != nil {
		return storedSession{}, ErrSessionUnavailable
	}
	if err := p.spendWindow(ctx, tx, global, total); err != nil {
		return storedSession{}, ErrSessionUnavailable
	}
	if err := p.spendWindow(ctx, tx, peerHash, source); err != nil {
		return storedSession{}, ErrSessionUnavailable
	}
	return storedSession{entry: entry, version: row.version, now: now}, nil
}

func (p *postgresSessionStorage) readWindow(ctx context.Context, tx pgx.Tx, peer []byte) (creationWindow, error) {
	const query = `SELECT ends_at, hits FROM iori.cli_login_windows WHERE scope = $1 AND peer_hash = $2 FOR UPDATE`
	var window creationWindow
	err := tx.QueryRow(ctx, query, p.scope[:], peer).Scan(&window.until, &window.count)
	return window, err
}

func (p *postgresSessionStorage) spendWindow(ctx context.Context, tx pgx.Tx, peer []byte, current creationWindow) error {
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
	columns := [...]string{"session_hash", "oauth_state_hash", "revision_browser_hash"}
	if lookup.index >= sessionIndex(len(columns)) || !isSessionToken(lookup.token) {
		return storedSession{}, ErrSessionNotFound
	}
	statement := `SELECT session_hash, oauth_state_hash, revision_browser_hash, expires_at, version, sealed, pg_catalog.clock_timestamp()
		FROM iori.cli_login_sessions WHERE scope = $1 AND ` + columns[lookup.index] + ` = $2`
	if lock {
		statement += ` FOR UPDATE`
	}
	var row sessionRow
	var now time.Time
	var sealed []byte
	err := query.QueryRow(ctx, statement, p.scope[:], sessionLookupDigest(lookup.index, lookup.token)).
		Scan(&row.id, &row.oauth, &row.revision, &row.expires, &row.version, &sealed, &now)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !row.expires.After(now)) {
		return storedSession{}, ErrSessionNotFound
	}
	if err != nil {
		return storedSession{}, ErrSessionUnavailable
	}
	entry, err := p.keys.open(p.scope, row, sealed)
	if err != nil {
		return storedSession{}, err
	}
	return storedSession{entry: entry, version: row.version, now: now.UTC()}, nil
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
		const remove = `DELETE FROM iori.cli_login_sessions WHERE scope = $1 AND session_hash = $2 AND version = $3`
		deleted, err := tx.Exec(ctx, remove, p.scope[:], sessionLookupDigest(sessionByID, current.entry.id), current.version)
		if err != nil || deleted.RowsAffected() != 1 {
			return 0, ErrSessionUnavailable
		}
		return 0, nil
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
		const update = `UPDATE iori.cli_login_sessions SET oauth_state_hash = $4, revision_browser_hash = $5,
			expires_at = $6, version = $7, sealed = $8 WHERE scope = $1 AND session_hash = $2 AND version = $3`
		updated, err := tx.Exec(ctx, update, p.scope[:], row.id, current.version, row.oauth, row.revision, row.expires, row.version, sealed)
		if err != nil || updated.RowsAffected() != 1 {
			return 0, ErrSessionUnavailable
		}
		return row.version, nil
	default:
		return 0, ErrSessionUnavailable
	}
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
