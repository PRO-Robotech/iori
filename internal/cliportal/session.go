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
	"sync"
	"time"

	"github.com/PRO-Robotech/corelib/acrlevel"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	sessionLifetime  = 5 * time.Minute
	codeLifetime     = time.Minute
	sessionSweep     = time.Second
	maxLiveSessions  = 1024
	maxCreatePerPeer = 20
	maxCreateTotal   = 240
	maxBadProofs     = 5
	maxGrantSize     = (16 << 10) - len("token=")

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

	transaction *session
	exchange    uint8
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
	id            string
	request       SessionRequest
	userCode      string
	expiresAt     time.Time
	phase         phase
	browserID     string
	oauthState    string
	oauthVerifier string
	oauthExchange uint8
	csrf          string
	credential    SessionCredential
	codeDigest    [sha256.Size]byte
	codeExpiresAt time.Time
	badProofs     int
	revisionURL   string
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

// SessionStore holds short-lived, process-local browser transactions. A restart
// discards them. Each portal origin must route all ceremony steps to one replica.
type SessionStore struct {
	portalOrigin string
	apiOrigins   map[string]struct{}
	allowedACRs  map[string]struct{}
	revisionACR  string
	now          func() time.Time

	mu        sync.Mutex
	sessions  map[string]*session
	oauth     map[string]*session
	revisions map[string]*session
	creations map[netip.Addr]creationWindow
	total     creationWindow
	sweeper   *time.Timer
}

func NewSessionStore(config SessionConfig) (*SessionStore, error) {
	if !isCanonicalHTTPSOrigin(config.PortalOrigin) || len(config.APIOrigins) == 0 {
		return nil, errors.New("CLI portal requires an exact HTTPS portal origin and API allowlist")
	}
	store := &SessionStore{
		portalOrigin: config.PortalOrigin,
		apiOrigins:   make(map[string]struct{}, len(config.APIOrigins)),
		allowedACRs:  make(map[string]struct{}, len(config.AllowedACRs)),
		now:          time.Now,
		sessions:     make(map[string]*session),
		oauth:        make(map[string]*session),
		revisions:    make(map[string]*session),
		creations:    make(map[netip.Addr]creationWindow),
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
	peer, err := netip.ParseAddr(rateKey)
	_, originAllowed := s.apiOrigins[request.APIOrigin]
	_, acrAllowed := s.allowedACRs[request.ACR]
	if err != nil || peer.Zone() != "" || !originAllowed || (request.ACR != "" && !acrAllowed) ||
		!validSessionCallback(request.Callback) || !isSessionToken(request.State) || !isSessionToken(request.CodeChallenge) {
		return SessionCreated{}, ErrInvalidSessionRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, err := s.reserveSession(peer)
	if err != nil {
		return SessionCreated{}, err
	}
	entry.request = request
	entry.userCode = newUserCode()
	return SessionCreated{
		SessionID: entry.id, VerificationURL: s.portalOrigin + sessionsPath + "/" + entry.id,
		UserCode: entry.userCode, ExpiresAt: entry.expiresAt.UTC(),
	}, nil
}

// reserveSession applies the same limits to CLI sign-in and revision sign-in.
// The caller holds s.mu.
func (s *SessionStore) reserveSession(peer netip.Addr) (*session, error) {
	peer = peer.Unmap()
	now := s.now()
	s.pruneExpired(now)
	total := s.total.current(now)
	source := s.creations[peer].current(now)
	if len(s.sessions) >= maxLiveSessions || total.count >= maxCreateTotal || source.count >= maxCreatePerPeer {
		return nil, ErrSessionRateLimited
	}
	total.count++
	source.count++
	s.total = total
	s.creations[peer] = source

	id := newSessionToken()
	for s.sessions[id] != nil {
		id = newSessionToken()
	}
	entry := &session{id: id, expiresAt: now.Add(sessionLifetime)}
	s.sessions[id] = entry
	s.scheduleSweep()
	return entry, nil
}

func (s *SessionStore) OpenBrowser(id, browserID string) (BrowserSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.liveSession(id, s.now())
	if entry == nil {
		return BrowserSession{}, ErrSessionNotFound
	}
	if entry.phase == waitingBrowser {
		entry.browserID = newSessionToken()
		s.beginOAuth(entry)
	} else if !sameSecret(browserID, entry.browserID) {
		return BrowserSession{}, ErrSessionNotFound
	}

	return entry.browserView()
}

func (s *SessionStore) beginOAuth(entry *session) {
	entry.oauthState = newSessionToken()
	for s.oauth[entry.oauthState] != nil {
		entry.oauthState = newSessionToken()
	}
	entry.oauthVerifier = newSessionToken()
	s.oauth[entry.oauthState] = entry
	entry.phase = waitingOAuth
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

// oauthBrowserBinding locates the browser binding for an incoming OAuth callback.
// The following claim must still prove browser ownership and consume the state.
func (s *SessionStore) oauthBrowserBinding(state string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.oauthSession(state)
	if entry == nil {
		return "", false, ErrSessionNotFound
	}
	return entry.id, entry.revisionURL != "", nil
}

func (s *SessionStore) ClaimOAuth(state, browserID string) (OAuthAttempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.oauthSession(state)
	if entry == nil || !sameSecret(browserID, entry.browserID) {
		return OAuthAttempt{}, ErrSessionNotFound
	}

	entry.oauthExchange++
	attempt := OAuthAttempt{
		SessionID: entry.id, Verifier: entry.oauthVerifier, ACR: entry.request.ACR,
		APIOrigin: entry.request.APIOrigin, transaction: entry, exchange: entry.oauthExchange, revisionURL: entry.revisionURL,
	}
	delete(s.oauth, entry.oauthState)
	entry.oauthState = ""
	entry.oauthVerifier = ""
	entry.phase = exchangingOAuth
	return attempt, nil
}

// RetryOAuth opens one fresh OAuth request after the owned callback reports that
// Kaname needs a browser login. The original session deadline and browser remain bound.
func (s *SessionStore) RetryOAuth(attempt OAuthAttempt) (BrowserSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.liveSession(attempt.SessionID, s.now())
	if !attempt.owns(entry) {
		return BrowserSession{}, ErrSessionNotFound
	}
	if entry.oauthExchange != 1 {
		s.drop(entry)
		return BrowserSession{}, ErrSessionNotFound
	}
	s.beginOAuth(entry)
	return entry.browserView()
}

func (attempt OAuthAttempt) owns(entry *session) bool {
	return entry != nil && entry == attempt.transaction && entry.phase == exchangingOAuth &&
		entry.oauthExchange == attempt.exchange
}

func (s *SessionStore) Authenticate(attempt OAuthAttempt, credential SessionCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	entry := s.liveSession(attempt.SessionID, now)
	if !attempt.owns(entry) {
		return ErrSessionNotFound
	}
	identity := credential.Identity
	rank := acrlevel.Rank(identity.ACR)
	if len(credential.AccessToken) == 0 || len(credential.AccessToken) > maxGrantSize ||
		!validSessionIdentity(identity) || rank == 0 || rank < acrlevel.Rank(entry.request.ACR) ||
		!now.Before(credential.ExpiresAt) {
		s.drop(entry)
		return ErrSessionNotFound
	}

	credential.ExpiresAt = credential.ExpiresAt.UTC()
	entry.credential = credential
	entry.csrf = newSessionToken()
	entry.phase = waitingApproval
	if entry.revisionURL != "" {
		entry.phase = viewingRevision
		entry.expiresAt = now.Add(revisionSessionLifetime)
	}
	return nil
}

// FailOAuth closes an exchange whose code cannot safely be attempted again.
func (s *SessionStore) FailOAuth(attempt OAuthAttempt) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.sessions[attempt.SessionID]
	if attempt.owns(entry) {
		s.drop(entry)
	}
}

func (s *SessionStore) Approve(ctx context.Context, id, browserID, csrf string, approve bool, verify VerifySessionCredential) (string, error) {
	s.mu.Lock()
	now := s.now()
	entry := s.liveSession(id, now)
	if entry == nil || entry.phase != waitingApproval ||
		!sameSecret(browserID, entry.browserID) || !sameSecret(csrf, entry.csrf) {
		s.mu.Unlock()
		return "", ErrSessionNotFound
	}
	entry.csrf = ""
	if !approve {
		s.drop(entry)
		s.mu.Unlock()
		return "", nil
	}

	entry.phase = verifyingApproval
	credential, timeout := entry.credential, entry.deadline().Sub(now)
	s.mu.Unlock()

	identity, verifyErr := checkSessionCredential(ctx, credential, timeout, verify)

	s.mu.Lock()
	defer s.mu.Unlock()
	now = s.now()
	if s.liveSession(id, now) != entry {
		return "", ErrSessionNotFound
	}
	if err := s.finishCredentialCheck(ctx, entry, identity, verifyErr); err != nil {
		if errors.Is(err, ErrSessionUnavailable) {
			entry.phase = waitingApproval
			entry.csrf = newSessionToken()
		}
		return "", err
	}
	code := newSessionToken()
	entry.codeDigest = sha256.Sum256([]byte(code))
	entry.codeExpiresAt = now.Add(codeLifetime)
	entry.phase = waitingRedeem
	entry.browserID = ""
	return entry.request.Callback + "?" + url.Values{
		"code": {code}, "state": {entry.request.State},
	}.Encode(), nil
}

func (s *SessionStore) Redeem(ctx context.Context, id, code, verifier string, verify VerifySessionCredential) (SessionRedeemed, error) {
	s.mu.Lock()
	now := s.now()
	entry := s.liveSession(id, now)
	if entry == nil || entry.phase != waitingRedeem {
		s.mu.Unlock()
		return SessionRedeemed{}, ErrSessionNotFound
	}
	if !entry.validProof(code, verifier) {
		entry.badProofs++
		if entry.badProofs >= maxBadProofs {
			s.drop(entry)
		}
		s.mu.Unlock()
		return SessionRedeemed{}, ErrSessionNotFound
	}

	entry.phase = verifyingRedeem
	credential, timeout := entry.credential, entry.deadline().Sub(now)
	s.mu.Unlock()

	identity, verifyErr := checkSessionCredential(ctx, credential, timeout, verify)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.liveSession(id, s.now()) != entry {
		return SessionRedeemed{}, ErrSessionNotFound
	}
	if err := s.finishCredentialCheck(ctx, entry, identity, verifyErr); err != nil {
		if errors.Is(err, ErrSessionUnavailable) {
			entry.phase = waitingRedeem
		}
		return SessionRedeemed{}, err
	}
	s.drop(entry)
	return SessionRedeemed{AccessToken: credential.AccessToken, ExpiresAt: credential.ExpiresAt}, nil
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

// finishCredentialCheck runs inside the lock, after checking the reserved entry
// is still live. It destroys a rejected credential before returning.
func (s *SessionStore) finishCredentialCheck(ctx context.Context, entry *session, identity SessionIdentity, err error) error {
	if errors.Is(err, ErrSessionNotFound) || (err == nil && identity != entry.credential.Identity) {
		s.drop(entry)
		return ErrSessionNotFound
	}
	if err != nil || ctx.Err() != nil {
		return ErrSessionUnavailable
	}
	return nil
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

func (s *SessionStore) liveSession(id string, now time.Time) *session {
	entry := s.sessions[id]
	if entry != nil && !now.Before(entry.deadline()) {
		s.drop(entry)
		return nil
	}
	return entry
}

func (s *SessionStore) oauthSession(state string) *session {
	entry := s.oauth[state]
	if entry == nil {
		return nil
	}
	return s.liveSession(entry.id, s.now())
}

func (s *SessionStore) drop(entry *session) {
	delete(s.sessions, entry.id)
	delete(s.oauth, entry.oauthState)
	if s.revisions[entry.browserID] == entry {
		delete(s.revisions, entry.browserID)
	}
	*entry = session{}
}

func (s *SessionStore) pruneExpired(now time.Time) {
	for _, entry := range s.sessions {
		if !now.Before(entry.deadline()) {
			s.drop(entry)
		}
	}
	for peer, window := range s.creations {
		if !now.Before(window.until) {
			delete(s.creations, peer)
		}
	}
}

// The one-shot sweeper exists only while entries or source rate windows live.
func (s *SessionStore) scheduleSweep() {
	if s.sweeper == nil && (len(s.sessions) != 0 || len(s.creations) != 0) {
		s.sweeper = time.AfterFunc(sessionSweep, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.sweeper = nil
			s.pruneExpired(s.now())
			s.scheduleSweep()
		})
	}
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
