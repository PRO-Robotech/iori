// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/acrlevel"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	sessionLifetime   = 5 * time.Minute
	codeLifetime      = time.Minute
	verificationLease = 30 * time.Second
	sessionSweep      = time.Second
	maxLiveSessions   = 1024
	maxCreatePerPeer  = 20
	maxCreateTotal    = 240
	maxBadProofs      = 5
	maxGrantSize      = (16 << 10) - len("token=")

	// SessionCreateRetryAfter is the duration of a creation quota window.
	SessionCreateRetryAfter = time.Minute
)

var (
	ErrInvalidSessionRequest = errors.New("invalid CLI session request")
	ErrSessionNotFound       = errors.New("CLI session not found")
	ErrSessionRateLimited    = errors.New("CLI session creation rate limit exceeded")
	ErrSessionUnavailable    = errors.New("CLI session verification unavailable")

	userCodeEncoding = base32.NewEncoding("23456789ABCDEFGHJKLMNPQRSTUVWXYZ").WithPadding(base32.NoPadding)
)

type SessionConfig struct {
	PortalOrigin string
	APIOrigins   []string
	AllowedACRs  []string
}

type SessionRequest struct {
	APIOrigin     string
	Callback      string
	State         string
	CodeChallenge string
	ACR           string
}

type SessionCreated struct {
	SessionID       string
	VerificationURL string
	UserCode        string
	ExpiresAt       time.Time
}

// BrowserSession contains either a pending OAuth request or a confirmation form.
type BrowserSession struct {
	BrowserID     string `json:"-"`
	OAuthState    string `json:"-"`
	OAuthVerifier string `json:"-"`
	ACR           string
	APIOrigin     string
	UserCode      string
	SubjectID     string
	AccountID     string
	ClientID      string
	CSRF          string `json:"-"`
	Authenticated bool
	ExpiresAt     time.Time
}

// OAuthAttempt belongs to a single consumed OAuth state and browser transaction.
type OAuthAttempt struct {
	SessionID string
	Verifier  string `json:"-"`
	ACR       string
	APIOrigin string

	version     int64
	boundID     string
	revisionURL string
}

type SessionIdentity struct {
	SubjectID string
	AccountID string
	ClientID  string
	Audience  string
	ACR       string
}

type SessionCredential struct {
	AccessToken string `json:"-"`
	Identity    SessionIdentity
	ExpiresAt   time.Time
}

type SessionRedeemed struct {
	AccessToken string
	ExpiresAt   time.Time
}

// VerifySessionCredential reloads the canonical identity and checks revocation.
// ErrSessionNotFound represents a definitive credential rejection.
type VerifySessionCredential func(context.Context, SessionCredential) (SessionIdentity, error)

type phase uint8

const (
	waitingBrowser phase = iota
	waitingOAuth
	exchangingOAuth
	waitingApproval
	verifyingApproval
	waitingRedeem
	verifyingRedeem
	viewingRevision
)

type session struct {
	id                string
	request           SessionRequest
	userCode          string
	expiresAt         time.Time
	phase             phase
	verificationUntil time.Time
	browserID         string
	oauthState        string
	oauthVerifier     string
	oauthExchange     uint8
	csrf              string
	credential        SessionCredential
	codeDigest        [sha256.Size]byte
	codeExpiresAt     time.Time
	badProofs         int
	revisionURL       string
}

// deadline includes the shorter lifetimes of any issued credential and bridge code.
func (entry *session) deadline() time.Time {
	expiry := entry.expiresAt
	if until := entry.credential.ExpiresAt; !until.IsZero() && until.Before(expiry) {
		expiry = until
	}
	if until := entry.codeExpiresAt; !until.IsZero() && until.Before(expiry) {
		expiry = until
	}
	return expiry
}

type creationWindow struct {
	until time.Time
	count int
}

func (w creationWindow) current(now time.Time) creationWindow {
	if !now.Before(w.until) {
		return creationWindow{until: now.Add(SessionCreateRetryAfter)}
	}
	return w
}

// SessionStore applies the same browser and credential state machine to either
// in-process transactions or the configured PostgreSQL session storage.
type SessionStore struct {
	portalOrigin string
	apiOrigins   map[string]struct{}
	allowedACRs  map[string]struct{}
	revisionACR  string
	storage      sessionPersistence
	binding      *PostgresSessionBinding
	*sessionMemory
}

func NewSessionStore(config SessionConfig) (*SessionStore, error) {
	memory := newSessionMemory()
	store, err := newSessionStore(config, memory)
	if err != nil {
		return nil, err
	}
	store.sessionMemory = memory
	return store, nil
}

func newSessionStore(config SessionConfig, storage sessionPersistence) (*SessionStore, error) {
	if !isCanonicalHTTPSOrigin(config.PortalOrigin) || len(config.APIOrigins) == 0 {
		return nil, errors.New("CLI portal requires an exact HTTPS portal origin and API allowlist")
	}
	store := &SessionStore{
		portalOrigin: config.PortalOrigin,
		apiOrigins:   make(map[string]struct{}, len(config.APIOrigins)),
		allowedACRs:  make(map[string]struct{}, len(config.AllowedACRs)),
		storage:      storage,
	}
	for _, origin := range config.APIOrigins {
		if !isCanonicalHTTPSOrigin(origin) {
			return nil, errors.New("invalid CLI portal API origin")
		}
		store.apiOrigins[origin] = struct{}{}
	}
	for _, acr := range config.AllowedACRs {
		if acrlevel.Rank(acr) == 0 {
			return nil, errors.New("invalid CLI portal ACR")
		}
		store.allowedACRs[acr] = struct{}{}
		if store.revisionACR == "" || acrlevel.Rank(acr) < acrlevel.Rank(store.revisionACR) {
			store.revisionACR = acr
		}
	}
	return store, nil
}

func (s *SessionStore) Create(request SessionRequest, rateKey string) (SessionCreated, error) {
	return s.createSession(context.Background(), request, rateKey)
}

func (s *SessionStore) createSession(ctx context.Context, request SessionRequest, rateKey string) (SessionCreated, error) {
	peer, err := netip.ParseAddr(rateKey)
	_, originAllowed := s.apiOrigins[request.APIOrigin]
	_, acrAllowed := s.allowedACRs[request.ACR]
	if err != nil || peer.Zone() != "" || !originAllowed || (request.ACR != "" && !acrAllowed) ||
		!validSessionCallback(request.Callback) || !isSessionToken(request.State) || !isSessionToken(request.CodeChallenge) {
		return SessionCreated{}, ErrInvalidSessionRequest
	}
	created, err := s.storage.create(ctx, peer, func(now time.Time) (*session, error) {
		return &session{id: newSessionToken(), expiresAt: now.Add(sessionLifetime), request: request, userCode: newUserCode()}, nil
	})
	if err != nil {
		return SessionCreated{}, err
	}
	entry := created.entry
	return SessionCreated{
		SessionID: entry.id, VerificationURL: s.portalOrigin + sessionsPath + "/" + entry.id,
		UserCode: entry.userCode, ExpiresAt: entry.expiresAt.UTC(),
	}, nil
}

func (s *SessionStore) OpenBrowser(id, browserID string) (BrowserSession, error) {
	return s.openBrowser(context.Background(), id, browserID)
}

func (s *SessionStore) openBrowser(ctx context.Context, id, browserID string) (BrowserSession, error) {
	var browser BrowserSession
	_, err := s.storage.change(ctx, sessionLookup{sessionByID, id}, 0, func(entry *session, now time.Time) (sessionChange, error) {
		change := sessionUnchanged
		if entry.phase == waitingBrowser {
			entry.browserID = newSessionToken()
			entry.beginOAuth()
			change = sessionWrite
		} else if !sameSecret(browserID, entry.browserID) {
			return sessionUnchanged, ErrSessionNotFound
		} else if entry.phase == verifyingApproval && !now.Before(entry.verificationUntil) {
			entry.resetApproval()
			change = sessionWrite
		}
		var err error
		browser, err = entry.browserView()
		return change, err
	})
	if err != nil {
		return BrowserSession{}, err
	}
	return browser, nil
}

func (entry *session) beginOAuth() {
	entry.oauthState = newSessionToken()
	entry.oauthVerifier = newSessionToken()
	entry.phase = waitingOAuth
}

func (entry *session) lookupTokens() (oauth, revision string) {
	if entry.phase == waitingOAuth {
		oauth = entry.oauthState
	}
	if entry.revisionURL != "" {
		revision = entry.browserID
	}
	return
}

func (entry *session) browserView() (BrowserSession, error) {
	browser := BrowserSession{
		BrowserID: entry.browserID, APIOrigin: entry.request.APIOrigin, ACR: entry.request.ACR,
		UserCode: entry.userCode, ExpiresAt: entry.deadline().UTC(),
	}
	switch entry.phase {
	case waitingOAuth:
		browser.OAuthState = entry.oauthState
		browser.OAuthVerifier = entry.oauthVerifier
	case waitingApproval:
		browser.Authenticated = true
		browser.SubjectID = entry.credential.Identity.SubjectID
		browser.AccountID = entry.credential.Identity.AccountID
		browser.ClientID = entry.credential.Identity.ClientID
		browser.CSRF = entry.csrf
	default:
		return BrowserSession{}, ErrSessionNotFound
	}
	return browser, nil
}

func (s *SessionStore) oauthBrowserBinding(state string) (string, bool, error) {
	return s.findOAuthBrowser(context.Background(), state)
}

// The callback reads the session ID to find the browser cookie. Claiming the
// OAuth state is a separate mutation that again checks browser ownership.
func (s *SessionStore) findOAuthBrowser(ctx context.Context, state string) (string, bool, error) {
	current, err := s.storage.read(ctx, sessionLookup{sessionByOAuth, state})
	if err != nil {
		return "", false, err
	}
	return current.entry.id, current.entry.revisionURL != "", nil
}

func (s *SessionStore) ClaimOAuth(state, browserID string) (OAuthAttempt, error) {
	return s.claimOAuth(context.Background(), state, browserID)
}

func (s *SessionStore) claimOAuth(ctx context.Context, state, browserID string) (OAuthAttempt, error) {
	var attempt OAuthAttempt
	version, err := s.storage.change(ctx, sessionLookup{sessionByOAuth, state}, 0, func(entry *session, _ time.Time) (sessionChange, error) {
		if entry.phase != waitingOAuth || !sameSecret(browserID, entry.browserID) {
			return sessionUnchanged, ErrSessionNotFound
		}
		entry.oauthExchange++
		attempt = OAuthAttempt{
			SessionID: entry.id, Verifier: entry.oauthVerifier, ACR: entry.request.ACR,
			APIOrigin: entry.request.APIOrigin, boundID: entry.id, revisionURL: entry.revisionURL,
		}
		entry.oauthState, entry.oauthVerifier = "", ""
		entry.phase = exchangingOAuth
		return sessionWrite, nil
	})
	if err != nil {
		return OAuthAttempt{}, err
	}
	attempt.version = version
	return attempt, nil
}

// RetryOAuth opens one fresh OAuth request after Kaname asks for browser login.
// The original deadline and browser binding still apply.
func (s *SessionStore) RetryOAuth(attempt OAuthAttempt) (BrowserSession, error) {
	return s.retryOAuth(context.Background(), attempt)
}

func (s *SessionStore) retryOAuth(ctx context.Context, attempt OAuthAttempt) (BrowserSession, error) {
	var browser BrowserSession
	err := s.changeOAuth(ctx, attempt, func(entry *session, _ time.Time) (sessionChange, error) {
		if entry.oauthExchange != 1 {
			return sessionDelete, ErrSessionNotFound
		}
		entry.beginOAuth()
		var err error
		browser, err = entry.browserView()
		return sessionWrite, err
	})
	if err != nil {
		return BrowserSession{}, err
	}
	return browser, nil
}

func (s *SessionStore) Authenticate(attempt OAuthAttempt, credential SessionCredential) error {
	return s.authenticate(context.Background(), attempt, credential)
}

func (s *SessionStore) authenticate(ctx context.Context, attempt OAuthAttempt, credential SessionCredential) error {
	return s.changeOAuth(ctx, attempt, func(entry *session, now time.Time) (sessionChange, error) {
		identity := credential.Identity
		rank := acrlevel.Rank(identity.ACR)
		if len(credential.AccessToken) == 0 || len(credential.AccessToken) > maxGrantSize ||
			!validSessionIdentity(identity) || rank == 0 || rank < acrlevel.Rank(entry.request.ACR) ||
			!now.Before(credential.ExpiresAt) || (s.binding != nil && (identity.ClientID != s.binding.ClientID || identity.Audience != s.binding.Audience)) {
			return sessionDelete, ErrSessionNotFound
		}
		credential.ExpiresAt = credential.ExpiresAt.UTC()
		entry.credential = credential
		entry.resetApproval()
		if entry.revisionURL != "" {
			entry.phase = viewingRevision
			entry.expiresAt = now.Add(revisionSessionLifetime)
		}
		return sessionWrite, nil
	})
}

// FailOAuth closes an exchange whose code cannot safely be attempted again.
func (s *SessionStore) FailOAuth(attempt OAuthAttempt) {
	s.failOAuth(context.Background(), attempt)
}

func (s *SessionStore) failOAuth(ctx context.Context, attempt OAuthAttempt) {
	// The HTTP request may have gone away, while the claim must remain consumed.
	_ = s.changeOAuth(context.WithoutCancel(ctx), attempt, func(_ *session, _ time.Time) (sessionChange, error) {
		return sessionDelete, nil
	})
}

func (s *SessionStore) changeOAuth(ctx context.Context, attempt OAuthAttempt, apply func(*session, time.Time) (sessionChange, error)) error {
	if attempt.version <= 0 || !sameSecret(attempt.SessionID, attempt.boundID) {
		return ErrSessionNotFound
	}
	_, err := s.storage.change(ctx, sessionLookup{sessionByID, attempt.SessionID}, attempt.version, func(entry *session, now time.Time) (sessionChange, error) {
		if entry.phase != exchangingOAuth {
			return sessionUnchanged, ErrSessionNotFound
		}
		return apply(entry, now)
	})
	return err
}

func (s *SessionStore) Approve(ctx context.Context, id, browserID, csrf string, approve bool, verify VerifySessionCredential) (string, error) {
	lookup := sessionLookup{sessionByID, id}
	var credential SessionCredential
	var timeout time.Duration
	version, err := s.storage.change(ctx, lookup, 0, func(entry *session, now time.Time) (sessionChange, error) {
		if entry.phase != waitingApproval || !sameSecret(browserID, entry.browserID) || !sameSecret(csrf, entry.csrf) {
			return sessionUnchanged, ErrSessionNotFound
		}
		if !approve {
			return sessionDelete, nil
		}
		entry.csrf = ""
		credential, timeout = entry.beginVerification(verifyingApproval, now)
		return sessionWrite, nil
	})
	if err != nil || !approve {
		return "", err
	}
	identity, verifyErr := checkSessionCredential(ctx, credential, timeout, verify)
	var redirect string
	err = s.finishVerification(ctx, lookup, version, verifyingApproval, identity, verifyErr, func(entry *session, now time.Time) sessionChange {
		code := newSessionToken()
		entry.codeDigest = sha256.Sum256([]byte(code))
		entry.codeExpiresAt = now.Add(codeLifetime)
		entry.phase = waitingRedeem
		entry.browserID = ""
		redirect = entry.request.Callback + "?" + url.Values{"code": {code}, "state": {entry.request.State}}.Encode()
		return sessionWrite
	})
	if err != nil {
		return "", err
	}
	return redirect, nil
}

func (s *SessionStore) Redeem(ctx context.Context, id, code, verifier string, verify VerifySessionCredential) (SessionRedeemed, error) {
	lookup := sessionLookup{sessionByID, id}
	var credential SessionCredential
	var timeout time.Duration
	version, err := s.storage.change(ctx, lookup, 0, func(entry *session, now time.Time) (sessionChange, error) {
		if entry.phase != waitingRedeem && (entry.phase != verifyingRedeem || now.Before(entry.verificationUntil)) {
			return sessionUnchanged, ErrSessionNotFound
		}
		if !entry.validProof(code, verifier) {
			entry.badProofs++
			if entry.badProofs >= maxBadProofs {
				return sessionDelete, ErrSessionNotFound
			}
			return sessionWrite, ErrSessionNotFound
		}
		credential, timeout = entry.beginVerification(verifyingRedeem, now)
		return sessionWrite, nil
	})
	if err != nil {
		return SessionRedeemed{}, err
	}
	identity, verifyErr := checkSessionCredential(ctx, credential, timeout, verify)
	err = s.finishVerification(ctx, lookup, version, verifyingRedeem, identity, verifyErr, func(_ *session, _ time.Time) sessionChange {
		return sessionDelete
	})
	if err != nil {
		return SessionRedeemed{}, err
	}
	return SessionRedeemed{AccessToken: credential.AccessToken, ExpiresAt: credential.ExpiresAt}, nil
}

func (entry *session) beginVerification(phase phase, now time.Time) (SessionCredential, time.Duration) {
	entry.phase = phase
	entry.verificationUntil = now.Add(verificationLease)
	return entry.credential, min(entry.deadline().Sub(now), verificationLease)
}

func (entry *session) resetApproval() {
	entry.phase = waitingApproval
	entry.csrf = newSessionToken()
	entry.verificationUntil = time.Time{}
}

func (s *SessionStore) finishVerification(ctx context.Context, lookup sessionLookup, version int64, expected phase,
	identity SessionIdentity, verifyErr error, succeed func(*session, time.Time) sessionChange,
) error {
	// Finalize local state even if the request was canceled. The original context
	// still controls whether a credential can be approved or redeemed.
	_, err := s.storage.change(context.WithoutCancel(ctx), lookup, version, func(entry *session, now time.Time) (sessionChange, error) {
		if entry.phase != expected || !now.Before(entry.verificationUntil) {
			return sessionUnchanged, ErrSessionNotFound
		}
		if errors.Is(verifyErr, ErrSessionNotFound) || (verifyErr == nil && identity != entry.credential.Identity) {
			return sessionDelete, ErrSessionNotFound
		}
		entry.verificationUntil = time.Time{}
		if verifyErr != nil || ctx.Err() != nil {
			if expected == verifyingApproval {
				entry.resetApproval()
			} else {
				entry.phase = waitingRedeem
			}
			return sessionWrite, ErrSessionUnavailable
		}
		return succeed(entry, now), nil
	})
	return err
}

func checkSessionCredential(ctx context.Context, credential SessionCredential, timeout time.Duration, verify VerifySessionCredential) (SessionIdentity, error) {
	if verify == nil {
		return SessionIdentity{}, ErrSessionUnavailable
	}
	check, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if check.Err() != nil {
		return SessionIdentity{}, ErrSessionUnavailable
	}
	identity, err := verify(check, credential)
	if check.Err() != nil {
		return SessionIdentity{}, ErrSessionUnavailable
	}
	return identity, err
}

func (entry *session) validProof(code, verifier string) bool {
	if !isSessionToken(code) || !validCodeVerifier(verifier) {
		return false
	}
	codeDigest := sha256.Sum256([]byte(code))
	codeMatches := subtle.ConstantTimeCompare(codeDigest[:], entry.codeDigest[:])
	challengeMatches := subtle.ConstantTimeCompare([]byte(s256(verifier)), []byte(entry.request.CodeChallenge))
	return codeMatches&challengeMatches == 1
}

func isCanonicalHTTPSOrigin(origin string) bool {
	canonical, err := ioriclient.NormalizeOrigin(origin)
	return err == nil && canonical == origin
}

func validSessionCallback(callback string) bool {
	authorityPath, ok := strings.CutPrefix(callback, "http://127.0.0.1:")
	port, token, hasPath := strings.Cut(authorityPath, "/iori-cli/")
	if !ok || !hasPath || len(port) == 0 || len(port) > 5 || !isSessionToken(token) {
		return false
	}
	number, err := strconv.ParseUint(port, 10, 16)
	return err == nil && number != 0 && strconv.FormatUint(number, 10) == port
}

func validSessionIdentity(identity SessionIdentity) bool {
	return len(identity.SubjectID) > 0 && len(identity.SubjectID) <= 128 &&
		len(identity.AccountID) <= 128 &&
		len(identity.ClientID) > 0 && len(identity.ClientID) <= 128 &&
		len(identity.Audience) > 0 && len(identity.Audience) <= 1024
}

func isSessionToken(value string) bool {
	if len(value) != base64.RawURLEncoding.EncodedLen(sha256.Size) || strings.ContainsAny(value, "\r\n") {
		return false
	}
	var decoded [sha256.Size]byte
	length, err := base64.RawURLEncoding.Strict().Decode(decoded[:], []byte(value))
	return err == nil && length == sha256.Size
}

func newSessionToken() string {
	var raw [sha256.Size]byte
	rand.Read(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func newUserCode() string {
	var random [5]byte
	rand.Read(random[:])
	code := userCodeEncoding.EncodeToString(random[:])
	return code[:4] + "-" + code[4:]
}

func sameSecret(presented, stored string) bool {
	return len(stored) != 0 && subtle.ConstantTimeCompare([]byte(presented), []byte(stored)) == 1
}

func s256(verifier string) string {
	digest := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func validCodeVerifier(verifier string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	for i := range len(verifier) {
		b := verifier[i]
		if !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' ||
			b == '-' || b == '.' || b == '_' || b == '~') {
			return false
		}
	}
	return true
}
