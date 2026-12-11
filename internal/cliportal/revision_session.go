// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/netip"
	"time"
)

const revisionSessionLifetime = 10 * time.Minute

func (s *SessionStore) startRevision(path, rateKey, browserID string) (BrowserSession, error) {
	peer, err := netip.ParseAddr(rateKey)
	if err != nil || peer.Zone() != "" || !isSessionToken(browserID) {
		return BrowserSession{}, ErrInvalidSessionRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A browser owns one exchange or viewer. An exchange already outside the
	// lock cannot publish after the browser starts again.
	if previous := s.revisions[browserID]; previous != nil {
		s.drop(previous)
	}
	entry, err := s.reserveSession(peer)
	if err != nil {
		return BrowserSession{}, err
	}
	entry.revisionURL = path
	entry.request.ACR = s.revisionACR
	entry.browserID = browserID
	s.revisions[browserID] = entry
	s.beginOAuth(entry)
	return entry.browserView()
}

func (s *SessionStore) revisionView(browserID, path string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.liveRevision(browserID)
	if entry == nil {
		return ""
	}
	return entry.revisionProof(path)
}

func (s *SessionStore) revisionCredential(browserID, path, proof string) (SessionCredential, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.liveRevision(browserID)
	if entry == nil || !sameSecret(proof, entry.revisionProof(path)) {
		return SessionCredential{}, false
	}
	return entry.credential, true
}

func (s *SessionStore) closeRevision(browserID, path, proof string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry := s.liveRevision(browserID); entry != nil && sameSecret(proof, entry.revisionProof(path)) {
		s.drop(entry)
	}
}

func (s *SessionStore) liveRevision(browserID string) *session {
	entry := s.revisions[browserID]
	if entry == nil {
		return nil
	}
	entry = s.liveSession(entry.id, s.now())
	if entry == nil || entry.phase != viewingRevision {
		return nil
	}
	return entry
}

func (entry *session) revisionProof(path string) string {
	mac := hmac.New(sha256.New, []byte(entry.csrf))
	_, _ = mac.Write([]byte(path))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
