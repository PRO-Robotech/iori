// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testPortalOrigin = "https://portal.example.org"
	testAPIOrigin    = "https://iori.example.org"
	testBrowserIP    = "192.0.2.10"
	testVerifier     = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)

func testSessionStore(t *testing.T) *SessionStore {
	t.Helper()
	store, err := NewSessionStore(SessionConfig{
		PortalOrigin: testPortalOrigin,
		APIOrigins:   []string{testAPIOrigin},
		AllowedACRs:  []string{"1", "2", "3"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func testSessionRequest() SessionRequest {
	state := sha256.Sum256([]byte("command state"))
	path := sha256.Sum256([]byte("command path"))
	challenge := sha256.Sum256([]byte(testVerifier))
	return SessionRequest{
		APIOrigin:     testAPIOrigin,
		Callback:      "http://127.0.0.1:32768/iori-cli/" + base64.RawURLEncoding.EncodeToString(path[:]),
		State:         base64.RawURLEncoding.EncodeToString(state[:]),
		CodeChallenge: base64.RawURLEncoding.EncodeToString(challenge[:]),
		ACR:           "2",
	}
}

func testCreate(t *testing.T, s *SessionStore) SessionCreated {
	t.Helper()
	created, err := s.Create(testSessionRequest(), testBrowserIP)
	if err != nil {
		t.Fatal(err)
	}
	return created
}

func testAuthenticate(t *testing.T, s *SessionStore, created SessionCreated) (BrowserSession, SessionCredential) {
	t.Helper()
	browser, err := s.OpenBrowser(created.SessionID, "")
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := s.ClaimOAuth(browser.OAuthState, browser.BrowserID)
	if err != nil {
		t.Fatal(err)
	}
	credential := testSessionCredential()
	if err := s.Authenticate(attempt, credential); err != nil {
		t.Fatal(err)
	}
	confirmed, err := s.OpenBrowser(created.SessionID, browser.BrowserID)
	if err != nil || !confirmed.Authenticated || confirmed.CSRF == "" {
		t.Fatalf("authenticated browser: authenticated %t, error %v", confirmed.Authenticated, err)
	}
	return confirmed, credential
}

func testSessionCredential() SessionCredential {
	return SessionCredential{
		AccessToken: "signed-access-token",
		Identity: SessionIdentity{
			SubjectID: "usr_subject", AccountID: "acc_account", ClientID: "uoc_iori_portal", Audience: "iori", ACR: "3",
		},
		ExpiresAt: time.Now().Add(time.Hour).UTC(),
	}
}

func testVerifySession(_ context.Context, credential SessionCredential) (SessionIdentity, error) {
	return credential.Identity, nil
}

func testApprove(t *testing.T, s *SessionStore, created SessionCreated, browser BrowserSession) *url.URL {
	t.Helper()
	target, err := s.Approve(t.Context(), created.SessionID, browser.BrowserID, browser.CSRF, true, testVerifySession)
	if err != nil {
		t.Fatal(err)
	}
	callback, err := url.Parse(target)
	if err != nil || len(callback.Query().Get("code")) != 43 {
		t.Fatalf("approve returned an invalid redirect: %v", err)
	}
	return callback
}

func TestSessionCreateValidatesExactCallbackOriginAndACR(t *testing.T) {
	store := testSessionStore(t)
	good := testSessionRequest()
	for _, test := range []struct {
		name   string
		mutate func(*SessionRequest)
	}{
		{"unlisted origin", func(r *SessionRequest) { r.APIOrigin = "https://elsewhere.example.org" }},
		{"origin alias", func(r *SessionRequest) { r.APIOrigin += "/" }},
		{"unsupported ACR", func(r *SessionRequest) { r.ACR = "4" }},
		{"remote callback", func(r *SessionRequest) { r.Callback = strings.Replace(r.Callback, "127.0.0.1", "192.0.2.10", 1) }},
		{"userinfo", func(r *SessionRequest) { r.Callback = strings.Replace(r.Callback, "127.0.0.1", "portal@127.0.0.1", 1) }},
		{"alternate loopback", func(r *SessionRequest) { r.Callback = strings.Replace(r.Callback, "127.0.0.1", "127.0.0.2", 1) }},
		{"absent port", func(r *SessionRequest) { r.Callback = strings.Replace(r.Callback, ":32768", "", 1) }},
		{"noncanonical port", func(r *SessionRequest) { r.Callback = strings.Replace(r.Callback, ":32768", ":032768", 1) }},
		{"oversized port", func(r *SessionRequest) { r.Callback = strings.Replace(r.Callback, ":32768", ":65536", 1) }},
		{"query", func(r *SessionRequest) { r.Callback += "?" }},
		{"fragment", func(r *SessionRequest) { r.Callback += "#" }},
		{"path extension", func(r *SessionRequest) { r.Callback += "/extra" }},
		{"escaped path", func(r *SessionRequest) { r.Callback = strings.Replace(r.Callback, "iori-cli", "iori%2dcli", 1) }},
		{"short state", func(r *SessionRequest) { r.State = "short" }},
		{"padded challenge", func(r *SessionRequest) { r.CodeChallenge += "=" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := good
			test.mutate(&req)
			if _, err := store.Create(req, testBrowserIP); !errors.Is(err, ErrInvalidSessionRequest) {
				t.Errorf("create rejected %s with %v", test.name, err)
			}
		})
	}
	created := testCreate(t, store)
	if got, want := created.VerificationURL, testPortalOrigin+"/cli/v1/sessions/"+created.SessionID; got != want {
		t.Errorf("verification URL = %s, want %s", got, want)
	}
	if len(created.SessionID) != 43 || len(created.UserCode) < 6 || created.ExpiresAt.Location() != time.UTC {
		t.Fatal("missing or invalid creation metadata")
	}
}

func TestSessionBindsBrowserAndIssuesOnlyAfterLiveVerification(t *testing.T) {
	store := testSessionStore(t)
	created := testCreate(t, store)
	request := testSessionRequest()
	browser, err := store.OpenBrowser(created.SessionID, "")
	if err != nil {
		t.Fatal(err)
	}
	if browser.OAuthState == request.State || browser.OAuthVerifier == testVerifier ||
		browser.OAuthState == browser.OAuthVerifier || browser.BrowserID == "" {
		t.Fatal("browser and CLI ceremony secrets overlap or are missing")
	}
	if id, revision, err := store.oauthBrowserBinding(browser.OAuthState); err != nil || id != created.SessionID || revision {
		t.Fatalf("OAuth state lookup: %v", err)
	}
	if _, err := store.OpenBrowser(created.SessionID, ""); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("unowned browser visit: %v", err)
	}
	if _, err := store.ClaimOAuth(browser.OAuthState, request.State); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("unowned OAuth callback: %v", err)
	}
	if _, err := store.Approve(t.Context(), created.SessionID, browser.BrowserID, "", true, testVerifySession); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("unauthenticated approval: %v", err)
	}
	attempt, err := store.ClaimOAuth(browser.OAuthState, browser.BrowserID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.oauthBrowserBinding(browser.OAuthState); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("OAuth state replay: %v", err)
	}
	if err := store.Authenticate(attempt, testSessionCredential()); err != nil {
		t.Fatal(err)
	}
	browser, err = store.OpenBrowser(created.SessionID, browser.BrowserID)
	if err != nil || !browser.Authenticated || browser.SubjectID != "usr_subject" || browser.AccountID != "acc_account" {
		t.Fatalf("browser confirmation after OAuth: %v", err)
	}
	if _, err := store.Approve(t.Context(), created.SessionID, browser.BrowserID, request.State, true, testVerifySession); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("wrong CSRF: %v", err)
	}
	redirect := testApprove(t, store, created, browser)
	code := redirect.Query().Get("code")
	redirect.RawQuery = ""
	if redirect.String() != request.Callback || code == browser.OAuthState || code == created.SessionID {
		t.Fatal("approval changed the callback or reused another secret")
	}
	if _, err := store.Approve(t.Context(), created.SessionID, browser.BrowserID, browser.CSRF, true, testVerifySession); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("approval replay: %v", err)
	}
}

func TestSessionRedeemHasOneWinnerAndReverifiesBeforeIssuance(t *testing.T) {
	store := testSessionStore(t)
	created := testCreate(t, store)
	browser, credential := testAuthenticate(t, store, created)
	callback := testApprove(t, store, created, browser)
	if query := callback.Query(); len(query) != 2 || query.Get("state") != testSessionRequest().State {
		t.Fatal("callback must carry just code and original CLI state")
	}
	code := callback.Query().Get("code")
	started := make(chan struct{})
	release := make(chan struct{})
	var winner sync.WaitGroup
	winner.Go(func() {
		result, err := store.Redeem(t.Context(), created.SessionID, code, testVerifier, func(ctx context.Context, current SessionCredential) (SessionIdentity, error) {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return SessionIdentity{}, ctx.Err()
			}
			return testVerifySession(ctx, current)
		})
		if err != nil || result.AccessToken != credential.AccessToken || !result.ExpiresAt.Equal(credential.ExpiresAt) {
			t.Errorf("winning redeem: %v", err)
		}
	})
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		close(release)
		winner.Wait()
		t.Fatal("redeem did not reach credential verification")
	}
	for range 5 {
		if _, err := store.Redeem(t.Context(), created.SessionID, code, testVerifier, testVerifySession); !errors.Is(err, ErrSessionNotFound) {
			t.Errorf("concurrent redeem: %v", err)
		}
	}
	close(release)
	winner.Wait()
	if _, err := store.Redeem(t.Context(), created.SessionID, code, testVerifier, testVerifySession); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("redeem replay: %v", err)
	}
}

func TestSessionClosesAfterFiveIncorrectProofs(t *testing.T) {
	store := testSessionStore(t)
	created := testCreate(t, store)
	browser, _ := testAuthenticate(t, store, created)
	code := testApprove(t, store, created, browser).Query().Get("code")
	unexpectedVerifier := strings.Repeat("a", 43)
	for range 5 {
		if _, err := store.Redeem(t.Context(), created.SessionID, code, unexpectedVerifier, testVerifySession); !errors.Is(err, ErrSessionNotFound) {
			t.Errorf("incorrect verifier: %v", err)
		}
	}
	if _, err := store.Redeem(t.Context(), created.SessionID, code, testVerifier, testVerifySession); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("redeem after five failed proofs: %v", err)
	}
}

func TestSessionExpiredReadOnlyVerificationCannotFinalizeAfterTakeover(t *testing.T) {
	store := testSessionStore(t)
	start := time.Now()
	setSessionTestTime(store, start)
	created := testCreate(t, store)
	browser, credential := testAuthenticate(t, store, created)
	code := testApprove(t, store, created, browser).Query().Get("code")
	started, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	finish := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(finish)
	type outcome struct {
		grant SessionRedeemed
		err   error
	}
	prior := make(chan outcome, 1)
	go func() {
		grant, err := store.Redeem(t.Context(), created.SessionID, code, testVerifier,
			func(_ context.Context, candidate SessionCredential) (SessionIdentity, error) {
				close(started)
				<-release
				return candidate.Identity, nil
			})
		prior <- outcome{grant, err}
	}()
	select {
	case <-started:
	case result := <-prior:
		t.Fatalf("verification did not reserve a claim: %v", result.err)
	}
	setSessionTestTime(store, start.Add(verificationLease+time.Second))
	grant, err := store.Redeem(t.Context(), created.SessionID, code, testVerifier, testVerifySession)
	if err != nil || grant.AccessToken != credential.AccessToken {
		t.Fatalf("expired read-only check did not permit exact recovery: %v", err)
	}
	finish()
	if outcome := <-prior; outcome.err != ErrSessionNotFound || outcome.grant.AccessToken != "" {
		t.Fatal("the expired claim delivered a second credential")
	}
}

func TestSessionUnavailableApprovalRotatesCSRFAndIdentityChangeClosesSession(t *testing.T) {
	store := testSessionStore(t)
	created := testCreate(t, store)
	browser, _ := testAuthenticate(t, store, created)
	outage := errors.New("private dependency failure")
	if _, err := store.Approve(t.Context(), created.SessionID, browser.BrowserID, browser.CSRF, true,
		func(context.Context, SessionCredential) (SessionIdentity, error) { return SessionIdentity{}, outage },
	); err != ErrSessionUnavailable {
		t.Fatalf("approval verification outage: %v", err)
	}
	if _, err := store.Approve(t.Context(), created.SessionID, browser.BrowserID, browser.CSRF, true, testVerifySession); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("approval CSRF replay after outage: %v", err)
	}
	reloaded, err := store.OpenBrowser(created.SessionID, browser.BrowserID)
	if err != nil || reloaded.CSRF == browser.CSRF || reloaded.CSRF == "" {
		t.Fatalf("reload after transient outage: %v", err)
	}
	redirect := testApprove(t, store, created, reloaded)
	code := redirect.Query().Get("code")
	if _, err := store.Redeem(t.Context(), created.SessionID, code, testVerifier,
		func(_ context.Context, current SessionCredential) (SessionIdentity, error) {
			identity := current.Identity
			identity.Audience = "other-audience"
			return identity, nil
		},
	); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("changed audience: %v", err)
	}
	if _, err := store.Redeem(t.Context(), created.SessionID, code, testVerifier, testVerifySession); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("redeem after mismatched audience: %v", err)
	}
}

func TestSessionDenialAndOAuthFailureCloseTheOwnedSession(t *testing.T) {
	store := testSessionStore(t)
	created := testCreate(t, store)
	browser, _ := testAuthenticate(t, store, created)
	if redirect, err := store.Approve(t.Context(), created.SessionID, browser.BrowserID, browser.CSRF, false, nil); err != nil || redirect != "" {
		t.Fatalf("denial issued redirect or failed: %v", err)
	}
	if _, err := store.OpenBrowser(created.SessionID, browser.BrowserID); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("open denied session: %v", err)
	}
	created = testCreate(t, store)
	browser, err := store.OpenBrowser(created.SessionID, "")
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := store.ClaimOAuth(browser.OAuthState, browser.BrowserID)
	if err != nil {
		t.Fatal(err)
	}
	store.FailOAuth(attempt)
	if err := store.Authenticate(attempt, testSessionCredential()); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("reuse failed OAuth attempt: %v", err)
	}
}

func setSessionTestTime(s *SessionStore, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = func() time.Time { return now }
}

func TestSessionCreationBudgetsRecoverAndSweepBoundedEntries(t *testing.T) {
	store := testSessionStore(t)
	start := time.Now()
	setSessionTestTime(store, start)
	request := testSessionRequest()
	for range maxCreatePerPeer {
		testCreate(t, store)
	}
	if _, err := store.Create(request, "::ffff:"+testBrowserIP); !errors.Is(err, ErrSessionRateLimited) {
		t.Fatalf("per-peer limit with mapped IP: %v", err)
	}
	for i := range maxCreateTotal - maxCreatePerPeer {
		peer := "198.51.100." + strconv.Itoa(i+1)
		if _, err := store.Create(request, peer); err != nil {
			t.Fatalf("creation %d under global quota: %v", i, err)
		}
	}
	if _, err := store.Create(request, "203.0.113.10"); !errors.Is(err, ErrSessionRateLimited) {
		t.Fatalf("global creation limit: %v", err)
	}
	for window := 1; window <= 4; window++ {
		setSessionTestTime(store, start.Add(time.Duration(window)*SessionCreateRetryAfter))
		count := min(maxCreateTotal, maxLiveSessions-window*maxCreateTotal)
		for i := range count {
			peer := "198.51.100." + strconv.Itoa(i+1)
			if _, err := store.Create(request, peer); err != nil {
				t.Fatalf("creation %d in window %d: %v", i, window, err)
			}
		}
	}
	if _, err := store.Create(request, "203.0.113.10"); !errors.Is(err, ErrSessionRateLimited) {
		t.Fatalf("full live session store: %v", err)
	}
	setSessionTestTime(store, start.Add(sessionLifetime))
	created := testCreate(t, store)
	if !created.ExpiresAt.Equal(start.Add(2 * sessionLifetime)) {
		t.Fatal("new session did not receive a complete lifetime after capacity recovered")
	}
}

func TestSessionCodeAndCredentialExpireDuringVerification(t *testing.T) {
	for _, target := range []string{"session", "bridge code", "credential"} {
		t.Run(target, func(t *testing.T) {
			store := testSessionStore(t)
			start := time.Now()
			setSessionTestTime(store, start)
			created := testCreate(t, store)
			opened, err := store.OpenBrowser(created.SessionID, "")
			if err != nil {
				t.Fatal(err)
			}
			attempt, err := store.ClaimOAuth(opened.OAuthState, opened.BrowserID)
			if err != nil {
				t.Fatal(err)
			}
			approveAt, expires := start, start.Add(codeLifetime)
			credential := testSessionCredential()
			switch target {
			case "session":
				expires = created.ExpiresAt
				approveAt = expires.Add(-10 * time.Second)
			case "credential":
				expires = start.Add(10 * time.Second)
				credential.ExpiresAt = expires
			}
			if err := store.Authenticate(attempt, credential); err != nil {
				t.Fatal(err)
			}
			setSessionTestTime(store, approveAt)
			browser, err := store.OpenBrowser(created.SessionID, opened.BrowserID)
			if err != nil {
				t.Fatal(err)
			}
			code := testApprove(t, store, created, browser).Query().Get("code")
			result, err := store.Redeem(t.Context(), created.SessionID, code, testVerifier,
				func(_ context.Context, credential SessionCredential) (SessionIdentity, error) {
					setSessionTestTime(store, expires)
					return credential.Identity, nil
				},
			)
			if err != ErrSessionNotFound || result.AccessToken != "" {
				t.Fatalf("redeem after %s expiry: %v", target, err)
			}
		})
	}
}

func TestSessionCodeCannotRedeemAnotherSessionOrSurviveRestart(t *testing.T) {
	store := testSessionStore(t)
	first := testCreate(t, store)
	firstBrowser, _ := testAuthenticate(t, store, first)
	firstCode := testApprove(t, store, first, firstBrowser).Query().Get("code")

	second := testCreate(t, store)
	secondBrowser, _ := testAuthenticate(t, store, second)
	secondCode := testApprove(t, store, second, secondBrowser).Query().Get("code")
	if _, err := store.Redeem(t.Context(), second.SessionID, firstCode, testVerifier, testVerifySession); err != ErrSessionNotFound {
		t.Fatalf("using first code in second session: %v", err)
	}
	if _, err := testSessionStore(t).Redeem(t.Context(), second.SessionID, secondCode, testVerifier, testVerifySession); err != ErrSessionNotFound {
		t.Fatalf("redeem after restart: %v", err)
	}
	if _, err := store.Redeem(t.Context(), second.SessionID, secondCode, testVerifier, testVerifySession); err != nil {
		t.Fatalf("second session's matching code: %v", err)
	}
}

func TestSessionOAuthLoginRetryIsBoundedAndRekeysBrowserCeremony(t *testing.T) {
	store := testSessionStore(t)
	created := testCreate(t, store)
	first, err := store.OpenBrowser(created.SessionID, "")
	if err != nil {
		t.Fatal(err)
	}
	firstAttempt, err := store.ClaimOAuth(first.OAuthState, first.BrowserID)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := store.RetryOAuth(firstAttempt)
	if err != nil {
		t.Fatal(err)
	}
	if retry.BrowserID != first.BrowserID || retry.APIOrigin != first.APIOrigin || retry.ACR != first.ACR ||
		retry.UserCode != first.UserCode || !retry.ExpiresAt.Equal(first.ExpiresAt) || retry.Authenticated {
		t.Fatal("login retry did not preserve the original browser transaction")
	}
	if retry.OAuthState == "" || retry.OAuthState == first.OAuthState ||
		retry.OAuthVerifier == "" || retry.OAuthVerifier == first.OAuthVerifier {
		t.Fatal("login retry reused previous OAuth state or verifier")
	}
	if _, err := store.ClaimOAuth(first.OAuthState, first.BrowserID); err != ErrSessionNotFound {
		t.Fatalf("previous state accepted: %v", err)
	}
	if _, err := store.ClaimOAuth(retry.OAuthState, first.OAuthState); err != ErrSessionNotFound {
		t.Fatalf("retry available outside original browser: %v", err)
	}
	secondAttempt, err := store.ClaimOAuth(retry.OAuthState, retry.BrowserID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RetryOAuth(firstAttempt); err != ErrSessionNotFound {
		t.Fatalf("first exchange reused during second exchange: %v", err)
	}
	if err := store.Authenticate(firstAttempt, testSessionCredential()); err != ErrSessionNotFound {
		t.Fatalf("first exchange can authenticate the second: %v", err)
	}
	store.FailOAuth(firstAttempt)
	if err := store.Authenticate(secondAttempt, testSessionCredential()); err != nil {
		t.Fatalf("fresh exchange invalidated by stale callback: %v", err)
	}
	browser, err := store.OpenBrowser(created.SessionID, retry.BrowserID)
	if err != nil || !browser.Authenticated {
		t.Fatalf("fresh exchange did not open confirmation: %v", err)
	}
	callback := testApprove(t, store, created, browser)
	if callback.Query().Get("state") != testSessionRequest().State {
		t.Fatal("login retry changed the CLI state")
	}
}

func TestSessionOAuthRepeatedLoginFailureClosesSession(t *testing.T) {
	store := testSessionStore(t)
	created := testCreate(t, store)
	first, err := store.OpenBrowser(created.SessionID, "")
	if err != nil {
		t.Fatal(err)
	}
	firstAttempt, err := store.ClaimOAuth(first.OAuthState, first.BrowserID)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := store.RetryOAuth(firstAttempt)
	if err != nil {
		t.Fatal(err)
	}
	secondAttempt, err := store.ClaimOAuth(retry.OAuthState, retry.BrowserID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RetryOAuth(secondAttempt); err != ErrSessionNotFound {
		t.Fatalf("third exchange allowed: %v", err)
	}
	if err := store.Authenticate(secondAttempt, testSessionCredential()); err != ErrSessionNotFound {
		t.Fatalf("second failed exchange survived exhausted retry budget: %v", err)
	}
	if _, err := store.OpenBrowser(created.SessionID, retry.BrowserID); err != ErrSessionNotFound {
		t.Fatalf("exhausted retry budget did not close session: %v", err)
	}
}

func TestSessionOAuthLoginRetryCannotExtendExpiredSession(t *testing.T) {
	store := testSessionStore(t)
	now := time.Now()
	setSessionTestTime(store, now)
	created := testCreate(t, store)
	browser, err := store.OpenBrowser(created.SessionID, "")
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := store.ClaimOAuth(browser.OAuthState, browser.BrowserID)
	if err != nil {
		t.Fatal(err)
	}
	setSessionTestTime(store, now.Add(sessionLifetime))
	if _, err := store.RetryOAuth(attempt); err != ErrSessionNotFound {
		t.Fatalf("expired exchange allowed retry: %v", err)
	}
}
