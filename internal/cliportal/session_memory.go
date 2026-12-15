// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

type sessionMemory struct {
	mu        sync.Mutex
	now       func() time.Time
	sessions  map[string]storedSession
	oauth     map[string]string
	revisions map[string]string
	creations map[netip.Addr]creationWindow
	total     creationWindow
	sweeper   *time.Timer
}

var _ sessionPersistence = (*sessionMemory)(nil)

func newSessionMemory() *sessionMemory {
	return &sessionMemory{
		now: time.Now, sessions: make(map[string]storedSession), oauth: make(map[string]string),
		revisions: make(map[string]string), creations: make(map[netip.Addr]creationWindow),
	}
}

func (m *sessionMemory) create(ctx context.Context, peer netip.Addr, build func(time.Time) (*session, error)) (storedSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() != nil {
		return storedSession{}, ErrSessionUnavailable
	}
	now := m.now()
	m.prune(now)
	entry, err := build(now)
	if err != nil {
		return storedSession{}, err
	}
	oauth, browser := entry.lookupTokens()
	if previous, ok := m.sessions[m.revisions[browser]]; ok {
		m.drop(previous.entry)
	}
	peer = peer.Unmap()
	total, source := m.total.current(now), m.creations[peer].current(now)
	if len(m.sessions) >= maxLiveSessions || total.count >= maxCreateTotal || source.count >= maxCreatePerPeer {
		return storedSession{}, ErrSessionRateLimited
	}
	if _, exists := m.sessions[entry.id]; exists || m.oauth[oauth] != "" {
		return storedSession{}, ErrSessionUnavailable
	}
	total.count++
	source.count++
	m.total, m.creations[peer] = total, source
	added := storedSession{entry: entry, version: 1, now: now}
	m.save(added)
	m.scheduleSweep()
	return cloneSession(added), nil
}

func (m *sessionMemory) read(ctx context.Context, lookup sessionLookup) (storedSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() != nil {
		return storedSession{}, ErrSessionUnavailable
	}
	current, err := m.find(lookup)
	if err != nil {
		return storedSession{}, err
	}
	return cloneSession(current), nil
}

func (m *sessionMemory) change(ctx context.Context, lookup sessionLookup, expected int64,
	apply func(*session, time.Time) (sessionChange, error),
) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() != nil {
		return 0, ErrSessionUnavailable
	}
	current, err := m.find(lookup)
	if err != nil || expected != 0 && current.version != expected {
		return 0, ErrSessionNotFound
	}
	next := cloneSession(current)
	change, result := apply(next.entry, next.now)
	if next.entry.id != current.entry.id {
		return 0, ErrSessionUnavailable
	}
	switch change {
	case sessionUnchanged:
		return current.version, result
	case sessionDelete:
		m.drop(current.entry)
		return 0, result
	case sessionWrite:
		oauth, browser := next.entry.lookupTokens()
		if owner := m.oauth[oauth]; owner != "" && owner != current.entry.id {
			return 0, ErrSessionUnavailable
		}
		if owner := m.revisions[browser]; owner != "" && owner != current.entry.id {
			return 0, ErrSessionUnavailable
		}
		m.drop(current.entry)
		next.version++
		m.save(next)
		return next.version, result
	default:
		return 0, ErrSessionUnavailable
	}
}

func (m *sessionMemory) find(lookup sessionLookup) (storedSession, error) {
	if !isSessionToken(lookup.token) {
		return storedSession{}, ErrSessionNotFound
	}
	id := lookup.token
	switch lookup.index {
	case sessionByID:
	case sessionByOAuth:
		id = m.oauth[id]
	case sessionByRevision:
		id = m.revisions[id]
	default:
		return storedSession{}, ErrSessionNotFound
	}
	current, ok := m.sessions[id]
	if !ok {
		return storedSession{}, ErrSessionNotFound
	}
	current.now = m.now()
	if !current.now.Before(current.entry.deadline()) {
		m.drop(current.entry)
		return storedSession{}, ErrSessionNotFound
	}
	return current, nil
}

func (m *sessionMemory) save(stored storedSession) {
	entry := stored.entry
	m.sessions[entry.id] = stored
	oauth, revision := entry.lookupTokens()
	if oauth != "" {
		m.oauth[oauth] = entry.id
	}
	if revision != "" {
		m.revisions[revision] = entry.id
	}
}

func (m *sessionMemory) drop(entry *session) {
	oauth, revision := entry.lookupTokens()
	delete(m.sessions, entry.id)
	delete(m.oauth, oauth)
	delete(m.revisions, revision)
	*entry = session{}
}

func cloneSession(stored storedSession) storedSession {
	entry := *stored.entry
	stored.entry = &entry
	return stored
}

func (m *sessionMemory) pruneExpired(ctx context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() != nil {
		return 0, ErrSessionUnavailable
	}
	return m.prune(m.now()), nil
}

func (m *sessionMemory) prune(now time.Time) int64 {
	count := len(m.sessions) + len(m.creations)
	for _, stored := range m.sessions {
		if !now.Before(stored.entry.deadline()) {
			m.drop(stored.entry)
		}
	}
	for peer, window := range m.creations {
		if !now.Before(window.until) {
			delete(m.creations, peer)
		}
	}
	return int64(count - len(m.sessions) - len(m.creations))
}

// The in-process sweeper exists only while a session or quota window is live.
func (m *sessionMemory) scheduleSweep() {
	if m.sweeper == nil && (len(m.sessions) != 0 || len(m.creations) != 0) {
		m.sweeper = time.AfterFunc(sessionSweep, func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.sweeper = nil
			m.prune(m.now())
			m.scheduleSweep()
		})
	}
}
