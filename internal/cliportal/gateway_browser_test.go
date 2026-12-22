// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/cliportal/portalroute"
	"github.com/PRO-Robotech/iori/internal/ioricred"
)

const (
	gatewayBrowserOrigin = "https://console.portal.test"
	gatewayAPIOrigin     = "https://api.portal.test"
	gatewayBrowserBearer = "gateway-browser-secret"
)

func gatewayBrowserSessions(t *testing.T) *SessionStore {
	t.Helper()
	store, err := NewSessionStore(SessionConfig{
		PortalOrigin: gatewayBrowserOrigin, APIOrigins: []string{gatewayAPIOrigin, gatewayBrowserOrigin}, AllowedACRs: []string{"2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func gatewayBrowserNoReads(t *testing.T) http.RoundTripper {
	t.Helper()
	return statsRoundTrip(func(r *http.Request) (*http.Response, error) {
		t.Fatalf("unexpected browser read of %s", r.URL.Path)
		return nil, nil
	})
}

func gatewayBrowserRequest(t *testing.T, h *Handler, r *http.Request, want int) *httptest.ResponseRecorder {
	t.Helper()
	reply := httptest.NewRecorder()
	h.ServeHTTP(reply, r)
	if reply.Code != want {
		t.Fatalf("%s %s returned %d, want %d, response %s", r.Method, r.URL.Path, reply.Code, want, reply.Body)
	}
	if reply.Header().Get("Cache-Control") != "no-store" || reply.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("browser response omitted sign-in protection headers")
	}
	if strings.Contains(reply.Body.String(), gatewayBrowserBearer) || strings.Contains(reply.Header().Get("Location"), gatewayBrowserBearer) {
		t.Fatal("browser response exposed the OAuth credential")
	}
	return reply
}

func TestGatewayBrowserOAuthAndLocalRead(t *testing.T) {
	store := gatewayBrowserSessions(t)
	backend := newBridgeBackend(gatewayBrowserBearer, time.Now().UTC().Add(4*time.Minute))
	calls := 0
	dispatcher := statsRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodGet || r.URL.String() != gatewayAPIOrigin+"/iori/v1/environments/"+revisionTestEnv+"/status?revision=7" ||
			r.Header.Get("Authorization") != "Bearer "+gatewayBrowserBearer || r.Header.Get("Cookie") != "" ||
			r.Header.Get("Origin") != "" || r.Header.Get(revisionViewHeader) != "" {
			t.Fatal("local read used the wrong origin, operation or recipient credential")
		}
		return &http.Response{
			StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(string(revisionTestStatus(7, 0)))),
		}, nil
	})
	h, err := NewGatewayBrowser(gatewayBrowserOrigin, store, backend, dispatcher, gatewayAPIOrigin)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path string, cookie *http.Cookie) *http.Request {
		req := httptest.NewRequestWithContext(t.Context(), method, gatewayBrowserOrigin+path, nil)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		return req
	}
	gatewayBrowserRequest(t, h, request(http.MethodGet, portalroute.ScriptPath, nil), http.StatusOK)
	page := gatewayBrowserRequest(t, h, request(http.MethodGet, revisionTestPath, nil), http.StatusOK)
	cookies := page.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != revisionCookie || !cookies[0].Secure || !cookies[0].HttpOnly ||
		cookies[0].Path != "/" || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatal("console did not set one protected browser session cookie")
	}
	cookie := cookies[0]
	start := request(http.MethodPost, revisionTestPath, cookie)
	start.Header.Set("Origin", gatewayAPIOrigin)
	gatewayBrowserRequest(t, h, start, http.StatusForbidden)
	start.Header.Set("Origin", gatewayBrowserOrigin)
	started := gatewayBrowserRequest(t, h, start, http.StatusOK)
	var authorization struct{ AuthorizationURL string }
	if err := json.Unmarshal(started.Body.Bytes(), &authorization); err != nil {
		t.Fatal(err)
	}
	target, err := url.Parse(authorization.AuthorizationURL)
	if err != nil || target.Host != "kaname.portal.test" || !isSessionToken(target.Query().Get("state")) {
		t.Fatal("browser sign-in did not return an OAuth request")
	}
	query := url.Values{"state": {target.Query().Get("state")}, "code": {"kaname-fixture-code"}}.Encode()
	callback := BrowserOAuthCallbackPath + "?" + query
	gatewayBrowserRequest(t, h, request(http.MethodGet, KanameOAuthCallbackPath+"?"+query, cookie), http.StatusNotFound)
	gatewayBrowserRequest(t, h, request(http.MethodPost, callback, cookie), http.StatusNotFound)
	gatewayBrowserRequest(t, h, request(http.MethodGet, "/console/%6fauth/callback?"+query, cookie), http.StatusNotFound)
	gatewayBrowserRequest(t, h, request(http.MethodGet, callback+"&"+query, cookie), http.StatusBadRequest)
	gatewayBrowserRequest(t, h, request(http.MethodGet, callback, nil), http.StatusNotFound)
	foreign := httptest.NewRequestWithContext(t.Context(), http.MethodGet, gatewayAPIOrigin+callback, nil)
	foreign.AddCookie(cookie)
	gatewayBrowserRequest(t, h, foreign, http.StatusNotFound)
	finished := gatewayBrowserRequest(t, h, request(http.MethodGet, callback, cookie), http.StatusSeeOther)
	if finished.Header().Get("Location") != revisionTestPath || finished.Header().Get("Set-Cookie") != "" || finished.Body.Len() != 0 ||
		backend.exchanges.Load() != 1 {
		t.Fatal("browser callback did not complete one exchange and return to the original view")
	}
	gatewayBrowserRequest(t, h, request(http.MethodGet, callback, cookie), http.StatusNotFound)
	page = gatewayBrowserRequest(t, h, request(http.MethodGet, revisionTestPath, cookie), http.StatusOK)
	match := regexp.MustCompile(`data-view="([A-Za-z0-9_-]{43})"`).FindStringSubmatch(page.Body.String())
	if len(match) != 2 {
		t.Fatal("console did not issue a read proof after sign-in")
	}
	read := request(http.MethodGet, revisionTestPath+"/status", nil)
	read.Header.Set(revisionViewHeader, match[1])
	read.Header.Set("Authorization", "Bearer browser-supplied")
	gatewayBrowserRequest(t, h, read, http.StatusUnauthorized)
	if calls != 0 {
		t.Fatal("browser Authorization header triggered a read without the bound session")
	}
	read.AddCookie(cookie)
	view := gatewayBrowserRequest(t, h, read, http.StatusOK)
	if calls != 1 || backend.verifies.Load() != 2 || !strings.Contains(view.Body.String(), `"revision":"7"`) {
		t.Fatal("console did not verify the active recipient and return the projected status")
	}
}

func TestGatewayBrowserRechecksKanameAfterReading(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(*bridgeBackend)
		status  int
		close   bool
		replace bool
	}{
		{name: "revoked", change: func(b *bridgeBackend) { b.failure.Store(1) }, status: http.StatusUnauthorized, close: true},
		{name: "unavailable", change: func(b *bridgeBackend) { b.failure.Store(2) }, status: http.StatusServiceUnavailable},
		{name: "changed identity", change: func(b *bridgeBackend) { b.grant.Identity.SubjectID = "user:replacement" }, status: http.StatusUnauthorized, close: true},
		{name: "changed expiry", change: func(b *bridgeBackend) { b.grant.Identity.ExpiresAt = b.grant.Identity.ExpiresAt.Add(time.Second) }, status: http.StatusUnauthorized, close: true},
		{name: "revoked after session replacement", change: func(b *bridgeBackend) { b.failure.Store(1) }, status: http.StatusUnauthorized, close: true, replace: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := gatewayBrowserSessions(t)
			backend := newBridgeBackend(gatewayBrowserBearer, time.Now().UTC().Add(4*time.Minute))
			credential := SessionCredential{
				AccessToken: backend.grant.AccessToken, Identity: sessionIdentity(backend.grant.Identity),
				ExpiresAt: backend.grant.Identity.ExpiresAt,
			}
			signIn := func(browser string) string {
				t.Helper()
				pending, err := store.startRevision(revisionTestPath, "192.0.2.1", browser)
				if err != nil {
					t.Fatal(err)
				}
				attempt, err := store.ClaimOAuth(pending.OAuthState, browser)
				if err != nil {
					t.Fatal(err)
				}
				if err := store.Authenticate(attempt, credential); err != nil {
					t.Fatal(err)
				}
				return store.revisionView(browser, revisionTestPath)
			}
			browser := newSessionToken()
			proof := signIn(browser)
			otherBrowser := newSessionToken()
			otherProof := signIn(otherBrowser)
			var replacementProof string
			calls := 0
			dispatcher := statsRoundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				if tc.replace {
					replacementProof = signIn(browser)
				}
				tc.change(backend)
				return &http.Response{
					StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
					Body: io.NopCloser(strings.NewReader(string(revisionTestStatus(7, 0)))),
				}, nil
			})
			h, err := NewGatewayBrowser(gatewayBrowserOrigin, store, backend, dispatcher, gatewayAPIOrigin)
			if err != nil {
				t.Fatal(err)
			}
			read := httptest.NewRequestWithContext(t.Context(), http.MethodGet, gatewayBrowserOrigin+revisionTestPath+"/status", nil)
			read.AddCookie(&http.Cookie{Name: revisionCookie, Value: browser})
			read.Header.Set(revisionViewHeader, proof)
			reply := gatewayBrowserRequest(t, h, read, tc.status)
			if calls != 1 || backend.verifies.Load() != 2 || reply.Body.Len() != 0 {
				t.Fatal("console failed to recheck the recipient and suppress the in-flight response")
			}
			if _, authenticated := store.revisionCredential(browser, revisionTestPath, proof); authenticated == tc.close {
				t.Fatal("console used the wrong session disposition after verifying the recipient")
			}
			if _, authenticated := store.revisionCredential(otherBrowser, revisionTestPath, otherProof); !authenticated {
				t.Fatal("console closed an unrelated session")
			}
			if tc.replace {
				if _, authenticated := store.revisionCredential(browser, revisionTestPath, replacementProof); !authenticated {
					t.Fatal("console closed the replacement session")
				}
			}
		})
	}
}

func TestGatewayBrowserRejectsCLIActionsAndState(t *testing.T) {
	store := gatewayBrowserSessions(t)
	backend := newBridgeBackend(gatewayBrowserBearer, time.Now().UTC().Add(4*time.Minute))
	h, err := NewGatewayBrowser(gatewayBrowserOrigin, store, backend, gatewayBrowserNoReads(t), gatewayAPIOrigin)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := NewLoginHandler(gatewayBrowserOrigin, store, backend)
	if err != nil {
		t.Fatal(err)
	}
	session, err := store.Create(SessionRequest{
		APIOrigin: gatewayAPIOrigin, Callback: "http://127.0.0.1:12345/iori-cli/" + s256("loopback"),
		State: s256("cli state"), CodeChallenge: s256("cli PKCE"), ACR: "2",
	}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	visit := httptest.NewRequestWithContext(t.Context(), http.MethodGet, session.VerificationURL, nil)
	start := gatewayBrowserRequest(t, cli, visit, http.StatusSeeOther)
	authorization, err := url.Parse(start.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	cliCookie := start.Result().Cookies()[0]
	query := url.Values{"state": {authorization.Query().Get("state")}, "code": {"kaname-fixture-code"}}.Encode()
	for _, trial := range []struct{ method, target string }{
		{http.MethodPost, gatewayBrowserOrigin + sessionsPath},
		{http.MethodGet, session.VerificationURL},
		{http.MethodPost, session.VerificationURL + ":approve"},
		{http.MethodPost, session.VerificationURL + ":redeem"},
		{http.MethodGet, gatewayBrowserOrigin + KanameOAuthCallbackPath + "?" + query},
		{http.MethodGet, gatewayBrowserOrigin + BrowserOAuthCallbackPath + "?" + query},
	} {
		req := httptest.NewRequestWithContext(t.Context(), trial.method, trial.target, nil)
		req.AddCookie(cliCookie)
		req.AddCookie(&http.Cookie{Name: revisionCookie, Value: cliCookie.Value})
		reply := gatewayBrowserRequest(t, h, req, http.StatusNotFound)
		if reply.Header().Get("Set-Cookie") != "" || backend.exchanges.Load() != 0 {
			t.Fatal("browser handler modified CLI cookies or exchanged CLI OAuth state")
		}
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, gatewayBrowserOrigin+KanameOAuthCallbackPath+"?"+query, nil)
	req.AddCookie(cliCookie)
	finished := gatewayBrowserRequest(t, cli, req, http.StatusSeeOther)
	if finished.Header().Get("Location") != sessionsPath+"/"+session.SessionID || backend.exchanges.Load() != 1 {
		t.Fatal("rejecting the browser callback consumed the CLI state")
	}
}

func TestGatewayBrowserOAuthFailureKeepsCLICookiesUntouched(t *testing.T) {
	store := gatewayBrowserSessions(t)
	backend := newBridgeBackend(gatewayBrowserBearer, time.Now().UTC().Add(4*time.Minute))
	h, err := NewGatewayBrowser(gatewayBrowserOrigin, store, backend, gatewayBrowserNoReads(t), gatewayAPIOrigin)
	if err != nil {
		t.Fatal(err)
	}
	for _, failure := range []struct {
		name, parameter, value string
		status                 int
	}{
		{"provider refusal", "error", "insufficient_user_authentication", http.StatusUnauthorized},
		{"exchange refusal", "code", "invalid-code", http.StatusNotFound},
	} {
		t.Run(failure.name, func(t *testing.T) {
			browser := newSessionToken()
			pending, err := store.startRevision(revisionTestPath, "192.0.2.1", browser)
			if err != nil {
				t.Fatal(err)
			}
			query := url.Values{"state": {pending.OAuthState}, failure.parameter: {failure.value}}.Encode()
			callback := httptest.NewRequestWithContext(t.Context(), http.MethodGet, gatewayBrowserOrigin+BrowserOAuthCallbackPath+"?"+query, nil)
			callback.AddCookie(&http.Cookie{Name: revisionCookie, Value: browser})
			reply := gatewayBrowserRequest(t, h, callback, failure.status)
			if reply.Header().Get("Set-Cookie") != "" {
				t.Fatal("browser OAuth failure changed a cookie")
			}
			gatewayBrowserRequest(t, h, callback, http.StatusNotFound)
		})
	}
}

func TestGatewayBrowserPinsOAuthAndAPIOrigins(t *testing.T) {
	const issuer = "https://kaname.portal.test"
	cert, roots := kanamePortalTestClientCert(t)
	config := KanameConfig{
		Origin: issuer, RedirectURI: gatewayBrowserOrigin + BrowserOAuthCallbackPath,
		ClientID: kanameFixtureClient, ClientSecret: kanameFixtureSecret, TLSConfig: &tls.Config{RootCAs: roots},
		TokenProfile: ioricred.Config{Issuer: issuer, Audience: gatewayAPIOrigin, PortalClientID: kanameFixtureClient},
		LiveAdmission: access.KanameConfig{
			IntrospectionURL: issuer + kanameIntrospectionPath, IAMAddress: "kaname.portal.test:443",
			Issuer: issuer, Audience: gatewayAPIOrigin, PortalClientID: kanameFixtureClient,
			TLSConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{cert}}, Timeout: time.Second,
		},
		UseIssuerJWKS: true,
	}
	backend, err := NewBrowserKaname(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	authorization, err := backend.BuildAuthorizationURL(newSessionToken(), s256("verifier"), "2")
	if err != nil {
		t.Fatal(err)
	}
	location, err := url.Parse(authorization)
	if err != nil || location.Query().Get("redirect_uri") != config.RedirectURI {
		t.Fatal("browser authorization request used a different callback")
	}
	if _, err := NewKaname(config); err == nil {
		t.Fatal("CLI OAuth client accepted the browser callback")
	}
	for _, redirect := range []string{
		gatewayBrowserOrigin + KanameOAuthCallbackPath,
		config.RedirectURI + "?",
		config.RedirectURI + "#fragment",
		config.RedirectURI + "/",
		strings.Replace(config.RedirectURI, "oauth", "%6fauth", 1),
		strings.Replace(config.RedirectURI, "https:", "http:", 1),
	} {
		modified := config
		modified.RedirectURI = redirect
		if _, err := NewBrowserKaname(modified); err == nil {
			t.Errorf("browser OAuth client accepted redirect %q", redirect)
		}
	}
	cliConfig := config
	cliConfig.RedirectURI = gatewayBrowserOrigin + KanameOAuthCallbackPath
	cli, err := NewKaname(cliConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	store := gatewayBrowserSessions(t)
	dispatcher := gatewayBrowserNoReads(t)
	for _, trial := range []struct {
		name, apiOrigin string
		client          Backend
		dispatcher      http.RoundTripper
	}{
		{"CLI callback", gatewayAPIOrigin, cli, dispatcher},
		{"cohosted API", gatewayBrowserOrigin, backend, dispatcher},
		{"unconfigured API", issuer, backend, dispatcher},
		{"missing dispatcher", gatewayAPIOrigin, backend, nil},
	} {
		t.Run(trial.name, func(t *testing.T) {
			if _, err := NewGatewayBrowser(gatewayBrowserOrigin, store, trial.client, trial.dispatcher, trial.apiOrigin); err == nil {
				t.Fatal("browser handler accepted invalid origin, client, or dispatcher configuration")
			}
		})
	}
	if _, err := NewGatewayBrowser(gatewayBrowserOrigin, store, backend, dispatcher, gatewayAPIOrigin); err != nil {
		t.Fatal(err)
	}
}
