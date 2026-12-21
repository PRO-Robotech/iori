// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPostgresCLILoginHTTPAcrossReplicas(t *testing.T) {
	_, firstPool, secondPool := sessionPostgresFixture(t)
	wal := &cliSessionFixtureWAL{}
	primaryKaname, fixture := newKanameOAuthFixture(t)
	newKaname := func(config KanameConfig) *Kaname {
		t.Helper()
		backend, err := NewKaname(config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = backend.Close() })
		return backend
	}
	secondKaname := newKaname(fixture.config)
	vaultConfig := fixture.config
	vaultConfig.ClientID, vaultConfig.ClientSecret = "oic-vault-fixture", "separate-vault-secret"
	vaultConfig.RedirectURI = "https://vault-login.example" + KanameOAuthCallbackPath
	vaultConfig.TokenProfile.PortalClientID, vaultConfig.LiveAdmission.PortalClientID = vaultConfig.ClientID, vaultConfig.ClientID
	vaultConfig.TokenProfile.Audience, vaultConfig.LiveAdmission.Audience = "https://openbao.example", "https://openbao.example"
	vaultKaname := newKaname(vaultConfig)
	makeHandler := func(pool *pgxpool.Pool, backend *Kaname, config KanameConfig) (*Handler, *SessionStore) {
		t.Helper()
		origin := strings.TrimSuffix(config.RedirectURI, KanameOAuthCallbackPath)
		store, err := NewPostgresSessionStore(pool, wal, SessionConfig{
			PortalOrigin: origin, APIOrigins: []string{kanameFixtureAudience}, AllowedACRs: []string{"1", "2"},
		}, PostgresSessionBinding{
			InstallationID: "test-iori", Issuer: config.Origin, Audience: config.TokenProfile.Audience, ClientID: config.ClientID,
		}, "v1", map[string][]byte{"v1": bytes.Repeat([]byte{7}, 32)})
		if err != nil {
			t.Fatal(err)
		}
		handler, err := NewLoginHandler(origin, store, backend)
		if err != nil {
			t.Fatal(err)
		}
		return handler, store
	}
	first, store := makeHandler(firstPool, primaryKaname, fixture.config)
	second, _ := makeHandler(secondPool, secondKaname, fixture.config)
	vault, _ := makeHandler(secondPool, vaultKaname, vaultConfig)
	if _, err := NewLoginHandler(first.origin, store, vaultKaname); err == nil {
		t.Fatal("the primary store was attached to the Vault OAuth client")
	}
	wrongCallback := fixture.config
	wrongCallback.RedirectURI = vaultConfig.RedirectURI
	if _, err := NewLoginHandler(first.origin, store, newKaname(wrongCallback)); err == nil {
		t.Fatal("the primary store was attached to a different OAuth callback")
	}

	reply := func(handler *Handler, method, path, contentType, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), method, handler.origin+path, strings.NewReader(body))
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	assertStatus := func(w *httptest.ResponseRecorder, status int) {
		t.Helper()
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("ceremony status %d, want %d with no-store", w.Code, status)
		}
	}
	const jsonType = "application/json"
	const formType = "application/x-www-form-urlencoded"
	bearer, expires := fixture.token(t, nil)
	fixture.expectBearer.Store(&bearer)
	type browserAttempt struct {
		path, callback string
		cookie         *http.Cookie
	}
	sessionRequest := func() string {
		command := testSessionRequest()
		return fmt.Sprintf(`{"apiOrigin":%q,"callback":%q,"state":%q,"codeChallenge":%q,"acr":"2"}`,
			kanameFixtureAudience, command.Callback, command.State, command.CodeChallenge)
	}
	wal.denied.Store(true)
	for _, handler := range []*Handler{first, second, vault} {
		assertStatus(reply(handler, http.MethodPost, sessionsPath, jsonType, sessionRequest(), nil), http.StatusServiceUnavailable)
	}
	wal.denied.Store(false)
	begin := func() browserAttempt {
		t.Helper()
		created := reply(first, http.MethodPost, sessionsPath, jsonType, sessionRequest(), nil)
		assertStatus(created, http.StatusCreated)
		var output struct{ VerificationURL string }
		if json.Unmarshal(created.Body.Bytes(), &output) != nil || !strings.HasPrefix(output.VerificationURL, first.origin+sessionsPath+"/") {
			t.Fatal("created session escaped its portal origin")
		}
		path := strings.TrimPrefix(output.VerificationURL, first.origin)
		assertStatus(reply(vault, http.MethodGet, path, "", "", nil), http.StatusNotFound)
		seen := reply(second, http.MethodGet, path, "", "", nil)
		assertStatus(seen, http.StatusSeeOther)
		authorize, err := url.Parse(seen.Header().Get("Location"))
		cookies := seen.Result().Cookies()
		if err != nil || len(cookies) != 1 || authorize.Path != kanameAuthorizePath {
			t.Fatal("another replica did not initiate the pinned browser transaction")
		}
		state := authorize.Query().Get("state")
		stored, err := store.storage.read(t.Context(), sessionLookup{sessionByOAuth, state})
		if err != nil || s256(stored.entry.oauthVerifier) != authorize.Query().Get("code_challenge") {
			t.Fatal("OAuth request does not use the challenge sealed by the other replica")
		}
		fixture.expectVerifier.Store(&stored.entry.oauthVerifier)
		callback := KanameOAuthCallbackPath + "?" + url.Values{"state": {state}, "code": {kanameFixtureCode}}.Encode()
		assertStatus(reply(vault, http.MethodGet, callback, "", "", cookies[0]), http.StatusNotFound)
		return browserAttempt{path: path, callback: callback, cookie: cookies[0]}
	}
	approve := func(browser browserAttempt) string {
		t.Helper()
		page := reply(first, http.MethodGet, browser.path, "", "", browser.cookie)
		assertStatus(page, http.StatusOK)
		csrf := csrfPattern.FindSubmatch(page.Body.Bytes())
		if len(csrf) != 2 || bytes.Contains(page.Body.Bytes(), []byte(bearer)) {
			t.Fatal("approval page has no browser proof or exposes the credential")
		}
		form := url.Values{"decision": {"approve"}, "csrf": {string(csrf[1])}}
		accepted := reply(second, http.MethodPost, browser.path+":approve", formType, form.Encode(), browser.cookie)
		assertStatus(accepted, http.StatusSeeOther)
		callback, err := url.Parse(accepted.Header().Get("Location"))
		want := testSessionRequest()
		if err != nil || callback.Scheme+"://"+callback.Host+callback.Path != want.Callback || callback.Query().Get("state") != want.State ||
			len(callback.Query().Get("code")) != 43 || bytes.Contains(accepted.Body.Bytes(), []byte(bearer)) {
			t.Fatal("approval did not return a bound opaque code to the exact loopback")
		}
		return fmt.Sprintf(`{"code":%q,"codeVerifier":%q}`, callback.Query().Get("code"), testVerifier)
	}

	fixture.reply.Store(&kanameOAuthReply{status: http.StatusOK, body: kanameTokenJSON(t, bearer)})
	browser := begin()
	wal.denied.Store(true)
	assertStatus(reply(first, http.MethodGet, browser.callback, "", "", browser.cookie), http.StatusServiceUnavailable)
	if fixture.exchanges.Load() != 0 {
		t.Fatal("unavailable CLI grant allowed a Kaname code exchange")
	}
	wal.denied.Store(false)
	assertStatus(reply(first, http.MethodGet, browser.callback, "", "", browser.cookie), http.StatusSeeOther)
	assertStatus(reply(second, http.MethodGet, browser.callback, "", "", browser.cookie), http.StatusNotFound)
	if fixture.exchanges.Load() != 1 || fixture.introspections.Load() != 1 || fixture.revocations.Load() != 1 {
		t.Fatal("one real authorization-code exchange did not check current Kaname admission")
	}
	redeem := approve(browser)
	assertStatus(reply(vault, http.MethodPost, browser.path+":redeem", jsonType, redeem, nil), http.StatusNotFound)
	fixture.revocationUnavailable.Store(true)
	blocked := reply(first, http.MethodPost, browser.path+":redeem", jsonType, redeem, nil)
	assertStatus(blocked, http.StatusServiceUnavailable)
	if bytes.Contains(blocked.Body.Bytes(), []byte(bearer)) {
		t.Fatal("unavailable revocation check exposed the credential")
	}
	fixture.revocationUnavailable.Store(false)
	checked := fixture.revocations.Load()
	responses := make(chan *httptest.ResponseRecorder, 2)
	for _, handler := range []*Handler{first, second} {
		go func(handler *Handler) {
			responses <- reply(handler, http.MethodPost, browser.path+":redeem", jsonType, redeem, nil)
		}(handler)
	}
	var granted int
	for range 2 {
		response := <-responses
		if response.Code == http.StatusOK {
			granted++
			var result struct{ AccessToken, ExpiresAt string }
			if json.Unmarshal(response.Body.Bytes(), &result) != nil || result.AccessToken != bearer || result.ExpiresAt != expires.Format(time.RFC3339) {
				t.Fatal("redeem did not return the original JWT and exact lifetime")
			}
		} else {
			assertStatus(response, http.StatusNotFound)
		}
	}
	if granted != 1 || fixture.revocations.Load() != checked+1 {
		t.Fatal("more than one replica redeemed or verified the claim, or a token escaped fresh verification")
	}
	assertStatus(reply(first, http.MethodPost, browser.path+":redeem", jsonType, redeem, nil), http.StatusNotFound)
	uncertain := begin()
	assertStatus(reply(second, http.MethodGet, uncertain.callback, "", "", uncertain.cookie), http.StatusSeeOther)
	uncertainRedeem := approve(uncertain)
	// Claim confirmation succeeds, Kaname checks the credential, and deletion
	// commits. Only its final WAL confirmation fails, so the JWT stays withheld.
	wal.failAt.Store(wal.confirms.Load() + 2)
	checked = fixture.revocations.Load()
	refused := reply(first, http.MethodPost, uncertain.path+":redeem", jsonType, uncertainRedeem, nil)
	assertStatus(refused, http.StatusServiceUnavailable)
	if fixture.revocations.Load() != checked+1 || bytes.Contains(refused.Body.Bytes(), []byte(bearer)) {
		t.Fatal("a verified credential escaped an unconfirmed PostgreSQL consumption")
	}
	wal.failAt.Store(0)
	assertStatus(reply(second, http.MethodPost, uncertain.path+":redeem", jsonType, uncertainRedeem, nil), http.StatusNotFound)

	lost := begin()
	fixture.reply.Store(&kanameOAuthReply{drop: true})
	assertStatus(reply(second, http.MethodGet, lost.callback, "", "", lost.cookie), http.StatusServiceUnavailable)
	assertStatus(reply(first, http.MethodGet, lost.callback, "", "", lost.cookie), http.StatusNotFound)
	if fixture.exchanges.Load() != 3 {
		t.Fatal("a different replica retried the authorization code after an unknown exchange outcome")
	}
}
