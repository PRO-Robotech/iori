// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/netip"
	"time"
)

const revisionSessionLifetime = 10 * time.Minute

func (s *SessionStore) startRevision(path, rateKey, browserID string) (BrowserSession, error) {
	return s.startRevisionSession(context.Background(), path, rateKey, browserID)
}

func (s *SessionStore) startRevisionSession(ctx context.Context, path, rateKey, browserID string) (BrowserSession, error) {
	peer, err := netip.ParseAddr(rateKey)
	if err != nil || peer.Zone() != "" || !isSessionToken(browserID) {
		return BrowserSession{}, ErrInvalidSessionRequest
	}
	stored, err := s.storage.create(ctx, peer, func(now time.Time) (*session, error) {
		entry := &session{id: newSessionToken(), expiresAt: now.Add(sessionLifetime), revisionURL: path, browserID: browserID}
		entry.request.ACR = s.revisionACR
		entry.beginOAuth()
		return entry, nil
	})
	if err != nil {
		return BrowserSession{}, err
	}
	return stored.entry.browserView()
}

func (s *SessionStore) revisionView(browserID, path string) string {
	proof, _ := s.viewRevision(context.Background(), browserID, path)
	return proof
}

func (s *SessionStore) viewRevision(ctx context.Context, browserID, path string) (string, error) {
	entry, err := s.liveRevision(ctx, browserID)
	if errors.Is(err, ErrSessionNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return entry.revisionProof(path), nil
}

func (s *SessionStore) revisionCredential(browserID, path, proof string) (SessionCredential, bool) {
	credential, err := s.readRevisionCredential(context.Background(), browserID, path, proof)
	return credential, err == nil
}

func (s *SessionStore) readRevisionCredential(ctx context.Context, browserID, path, proof string) (SessionCredential, error) {
	entry, err := s.liveRevision(ctx, browserID)
	if err != nil {
		return SessionCredential{}, err
	}
	if !sameSecret(proof, entry.revisionProof(path)) {
		return SessionCredential{}, ErrSessionNotFound
	}
	return entry.credential, nil
}

func (s *SessionStore) closeRevision(browserID, path, proof string) {
	s.closeRevisionSession(context.Background(), browserID, path, proof)
}

func (s *SessionStore) closeRevisionSession(ctx context.Context, browserID, path, proof string) {
	_, _ = s.storage.change(context.WithoutCancel(ctx), sessionLookup{sessionByRevision, browserID}, 0, func(entry *session, _ time.Time) (sessionChange, error) {
		if entry.phase == viewingRevision && sameSecret(proof, entry.revisionProof(path)) {
			return sessionDelete, nil
		}
		return sessionUnchanged, nil
	})
}

func (s *SessionStore) liveRevision(ctx context.Context, browserID string) (*session, error) {
	stored, err := s.storage.read(ctx, sessionLookup{sessionByRevision, browserID})
	if err != nil {
		return nil, err
	}
	if stored.entry.phase != viewingRevision {
		return nil, ErrSessionNotFound
	}
	return stored.entry, nil
}

func (entry *session) revisionProof(path string) string {
	mac := hmac.New(sha256.New, []byte(entry.csrf))
	_, _ = mac.Write([]byte(path))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
