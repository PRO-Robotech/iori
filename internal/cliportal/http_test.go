// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	httpFixtureAPI = "https://iori.portal.test"
	httpFixtureID  = "portal-fixture"
)

type bridgeBackend struct {
	grant       AccessGrant
	exchangeErr error
	challenge   atomic.Pointer[string]
	exchanges   atomic.Int32
	verifies    atomic.Int32
	failure     atomic.Int32
}

func (b *bridgeBackend) BuildAuthorizationURL(state, challenge, _ string) (string, error) {
	b.challenge.Store(&challenge)
	return "https://kaname.portal.test/iam/v1/authorize?state=" + url.QueryEscape(state), nil
}

func (b *bridgeBackend) BuildLoginURL(authorizationURL string) (string, error) {
	return "https://kaname.portal.test/login?returnTo=" + url.QueryEscape(strings.TrimPrefix(authorizationURL, "https://kaname.portal.test")), nil
}

func (b *bridgeBackend) Exchange(_ context.Context, code, verifier, _ string) (AccessGrant, error) {
	b.exchanges.Add(1)
	challenge := b.challenge.Load()
	if code != "kaname-fixture-code" || challenge == nil || *challenge != s256(verifier) {
		return AccessGrant{}, ErrInvalidCredential
	}
	return b.grant, b.exchangeErr
}

func (b *bridgeBackend) Verify(_ context.Context, token, acr string) (Identity, error) {
	b.verifies.Add(1)
	if b.failure.Load() == 1 || token != b.grant.AccessToken || acr != b.grant.Identity.ACR {
		return Identity{}, ErrInvalidCredential
	}
	if b.failure.Load() == 2 {
		return Identity{}, ErrKanameUnavailable
	}
	return b.grant.Identity, nil
}

func newBridgeBackend(token string, expires time.Time) *bridgeBackend {
	return &bridgeBackend{grant: AccessGrant{AccessToken: token, Identity: Identity{
		SubjectID: "user:cli-human", ClientID: httpFixtureID, Audience: httpFixtureAPI, ACR: "2", ExpiresAt: expires,
	}}}
}

type httpBridge struct {
	server  *httptest.Server
	api     string
	backend *bridgeBackend
	client  *http.Client
	browser *http.Client
}

func newHTTPBridge(t *testing.T, api string, backend *bridgeBackend) httpBridge {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	t.Cleanup(server.Close)
	origin := "https://" + server.Listener.Addr().String()
	sessions, err := NewSessionStore(SessionConfig{PortalOrigin: origin, APIOrigins: []string{api}, AllowedACRs: []string{"1", "2", "3"}})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandler(origin, sessions, backend, api, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(handler.CloseIdleConnections)
	server.Config.Handler = handler
	return startHTTPBridge(t, server, api, backend)
}

func startHTTPBridge(t *testing.T, server *httptest.Server, api string, backend *bridgeBackend) httpBridge {
	t.Helper()
	server.StartTLS()
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client.Timeout = 2 * time.Second
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := *client
	browser.Jar = jar
	return httpBridge{server: server, api: api, backend: backend, client: client, browser: &browser}
}

type bridgeReply struct {
	header http.Header
	body   []byte
}

func bridgeRequest(t *testing.T, client *http.Client, method, endpoint, contentType string, data []byte, status int) bridgeReply {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, endpoint, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil || resp.StatusCode != status {
		t.Fatalf("expected HTTP %d, received %d, read error %v", status, resp.StatusCode, err)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("portal response did not protect the sign-in ceremony")
	}
	return bridgeReply{header: resp.Header, body: body}
}

var csrfPattern = regexp.MustCompile(`name="csrf" value="([A-Za-z0-9_-]{43})"`)

type testApproval struct {
	csrf string
	page string
}

func (b httpBridge) finishBrowserOAuth(t *testing.T, verificationURL string) testApproval {
	t.Helper()
	visit := bridgeRequest(t, b.browser, http.MethodGet, verificationURL, "", nil, http.StatusSeeOther)
	location, err := url.Parse(visit.header.Get("Location"))
	if err != nil || location.Host != "kaname.portal.test" {
		t.Fatal("CLI browser did not receive the pinned authority")
	}
	if cookies := visit.header.Get("Set-Cookie"); !strings.Contains(cookies, "HttpOnly") ||
		!strings.Contains(cookies, "Secure") || !strings.Contains(cookies, "SameSite=Lax") {
		t.Fatal("portal set an unsafe browser cookie")
	}
	firstState := location.Query().Get("state")
	first := b.server.URL + KanameOAuthCallbackPath + "?" + url.Values{
		"state": {firstState}, "error": {"login_required"},
	}.Encode()
	bridgeRequest(t, b.client, http.MethodGet, first, "", nil, http.StatusNotFound)
	login := bridgeRequest(t, b.browser, http.MethodGet, first, "", nil, http.StatusSeeOther)
	loginURL, err := url.Parse(login.header.Get("Location"))
	if err != nil || loginURL.Host != "kaname.portal.test" || loginURL.Path != "/login" {
		t.Fatal("cold authorization did not select the pinned login page")
	}
	returnTo, err := url.Parse(loginURL.Query().Get("returnTo"))
	if err != nil || returnTo.IsAbs() || returnTo.Path != "/iam/v1/authorize" || !isSessionToken(returnTo.Query().Get("state")) ||
		returnTo.Query().Get("state") == firstState {
		t.Fatal("cold authorization reused the first OAuth state")
	}
	bridgeRequest(t, b.browser, http.MethodGet, first, "", nil, http.StatusNotFound)
	callback := b.server.URL + KanameOAuthCallbackPath + "?" + url.Values{
		"state": {returnTo.Query().Get("state")}, "code": {"kaname-fixture-code"}, "scope": {kanameScope},
	}.Encode()
	bridgeRequest(t, b.browser, http.MethodGet, callback+"&scope=openid", "", nil, http.StatusBadRequest)
	bridgeRequest(t, b.browser, http.MethodGet, strings.Replace(callback, "scope=openid", "scope=profile", 1), "", nil, http.StatusBadRequest)
	bridgeRequest(t, b.client, http.MethodGet, callback, "", nil, http.StatusNotFound)
	ok := bridgeRequest(t, b.browser, http.MethodGet, callback, "", nil, http.StatusSeeOther)
	if ok.header.Get("Location") != strings.TrimPrefix(verificationURL, b.server.URL) || len(ok.body) != 0 {
		t.Fatal("OAuth callback did not redirect to the clean approval page")
	}
	bridgeRequest(t, b.browser, http.MethodGet, callback, "", nil, http.StatusNotFound)
	page := bridgeRequest(t, b.browser, http.MethodGet, verificationURL, "", nil, http.StatusOK)
	csrf := csrfPattern.FindSubmatch(page.body)
	if len(csrf) != 2 || !bytes.Contains(page.body, []byte(b.backend.grant.Identity.SubjectID)) ||
		!bytes.Contains(page.body, []byte(b.api)) || bytes.Contains(page.body, []byte(b.backend.grant.AccessToken)) {
		t.Fatal("approval page lost the binding or exposed the credential")
	}
	return testApproval{csrf: string(csrf[1]), page: string(page.body)}
}

func (b httpBridge) approveBrowser(t *testing.T, verificationURL, csrf string, status int) bridgeReply {
	t.Helper()
	form := url.Values{"decision": {"approve"}, "csrf": {csrf}}
	return bridgeRequest(t, b.browser, http.MethodPost, verificationURL+":approve", "application/x-www-form-urlencoded", []byte(form.Encode()), status)
}

func TestPortalHTTPConfirmsAndConsumesExactSession(t *testing.T) {
	grant := newBridgeBackend("test-secret-access-token", time.Now().UTC().Add(4*time.Minute))
	b := newHTTPBridge(t, httpFixtureAPI, grant)
	state := s256("CLI exact state")
	verifier := s256("CLI exact verifier")
	callback := "http://127.0.0.1:12345/iori-cli/" + s256("CLI exact callback")
	data := fmt.Appendf(nil, `{"apiOrigin":%q,"callback":%q,"state":%q,"codeChallenge":%q,"acr":"2"}`, httpFixtureAPI, callback, state, s256(verifier))
	root := b.server.URL + sessionsPath
	bridgeRequest(t, b.client, http.MethodPost, root, "application/json", []byte(`{"acr":null}`), http.StatusBadRequest)
	bridgeRequest(t, b.client, http.MethodPost, root, "application/json", []byte(`{"acr":"1","acr":"2"}`), http.StatusBadRequest)
	bridgeRequest(t, b.client, http.MethodPost, root, "application/json", bytes.Replace(data, []byte("127.0.0.1"), []byte("other.test"), 1), http.StatusBadRequest)
	created := bridgeRequest(t, b.client, http.MethodPost, root, "application/json", data, http.StatusCreated)
	var session struct {
		VerificationURL, UserCode string
	}
	if json.Unmarshal(created.body, &session) != nil || !strings.HasPrefix(session.VerificationURL, root+"/") || session.UserCode == "" {
		t.Fatal("invalid portal-created session")
	}
	browser := b.finishBrowserOAuth(t, session.VerificationURL)
	if !strings.Contains(browser.page, session.UserCode) || grant.exchanges.Load() != 1 {
		t.Fatal("one Kaname exchange must yield the user's confirmation code")
	}
	bridgeRequest(t, b.client, http.MethodPost, session.VerificationURL+":redeem", "application/json",
		fmt.Appendf(nil, `{"code":%q,"codeVerifier":%q}`, s256("unapproved"), verifier), http.StatusNotFound)
	b.approveBrowser(t, session.VerificationURL, s256("wrong csrf"), http.StatusNotFound)
	grant.failure.Store(2)
	b.approveBrowser(t, session.VerificationURL, browser.csrf, http.StatusServiceUnavailable)
	grant.failure.Store(0)
	page := bridgeRequest(t, b.browser, http.MethodGet, session.VerificationURL, "", nil, http.StatusOK)
	csrf := csrfPattern.FindSubmatch(page.body)
	if len(csrf) != 2 || string(csrf[1]) == browser.csrf {
		t.Fatal("the attempted approval did not rotate CSRF")
	}
	approved := b.approveBrowser(t, session.VerificationURL, string(csrf[1]), http.StatusSeeOther)
	location, err := url.Parse(approved.header.Get("Location"))
	if err != nil || len(approved.body) != 0 || !strings.HasPrefix(location.String(), callback+"?") ||
		location.Query().Get("state") != state || len(location.Query()) != 2 || location.Query().Get("code") == "" ||
		strings.Contains(location.String(), grant.grant.AccessToken) {
		t.Fatal("loopback received anything beyond the bound code and state")
	}
	endpoint := session.VerificationURL + ":redeem"
	data = fmt.Appendf(nil, `{"code":%q,"codeVerifier":%q}`, location.Query().Get("code"), verifier)
	grant.failure.Store(2)
	bridgeRequest(t, b.client, http.MethodPost, endpoint, "application/json", data, http.StatusServiceUnavailable)
	grant.failure.Store(0)
	redeemed := bridgeRequest(t, b.client, http.MethodPost, endpoint, "application/json", data, http.StatusOK)
	if !bytes.Contains(redeemed.body, []byte(grant.grant.AccessToken)) || grant.verifies.Load() != 4 {
		t.Fatal("one fresh original credential was not returned")
	}
	bridgeRequest(t, b.client, http.MethodPost, endpoint, "application/json", data, http.StatusNotFound)
}

type portalRequestBody struct {
	*strings.Reader
	closed bool
}

func (b *portalRequestBody) Close() error {
	b.closed = true
	return nil
}

func TestPortalHTTPBodyLimit(t *testing.T) {
	const origin = "https://portal.test"
	sessions, err := NewSessionStore(SessionConfig{PortalOrigin: origin, APIOrigins: []string{httpFixtureAPI}, AllowedACRs: []string{"2"}})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewLoginHandler(origin, sessions, newBridgeBackend("fixture-token", time.Now().Add(time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	callback := "http://127.0.0.1:12345/iori-cli/" + s256("body limit callback")
	payload := fmt.Sprintf(`{"apiOrigin":%q,"callback":%q,"state":%q,"codeChallenge":%q,"acr":"2"}`,
		httpFixtureAPI, callback, s256("body limit state"), s256("body limit challenge"))
	atLimit := payload + strings.Repeat(" ", maxPortalInput-len(payload))
	overLimit := atLimit + strings.Repeat(" ", 64)
	for _, tc := range []struct {
		name          string
		input         string
		contentLength int64
		changeHeader  func(http.Header)
		status        int
		read          int
	}{
		{name: "below the limit", input: payload, contentLength: int64(len(payload)), status: http.StatusCreated, read: len(payload)},
		{name: "exact declared limit", input: atLimit, contentLength: maxPortalInput, status: http.StatusCreated, read: maxPortalInput},
		{name: "exact chunked limit", input: atLimit, contentLength: -1, status: http.StatusCreated, read: maxPortalInput},
		{name: "oversized declaration", input: payload, contentLength: maxPortalInput + 1, status: http.StatusBadRequest},
		{name: "oversized chunked body", input: overLimit, contentLength: -1, status: http.StatusBadRequest, read: maxPortalInput + 1},
		{name: "duplicate content type", input: payload, contentLength: -1, status: http.StatusBadRequest,
			changeHeader: func(h http.Header) { h.Add("Content-Type", "application/json") }},
		{name: "encoded body", input: payload, contentLength: -1, status: http.StatusBadRequest,
			changeHeader: func(h http.Header) { h.Set("Content-Encoding", "gzip") }},
		{name: "unsupported charset", input: payload, contentLength: -1, status: http.StatusBadRequest,
			changeHeader: func(h http.Header) { h.Set("Content-Type", "application/json; charset=latin1") }},
		{name: "invalid UTF-8", input: payload + "\xff", contentLength: -1, status: http.StatusBadRequest, read: len(payload) + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := &portalRequestBody{Reader: strings.NewReader(tc.input)}
			req := httptest.NewRequest(http.MethodPost, origin+sessionsPath, body)
			req.ContentLength = tc.contentLength
			if tc.contentLength < 0 {
				req.TransferEncoding = []string{"chunked"}
			}
			req.Header.Set("Content-Type", "application/json; charset=UTF-8")
			if tc.changeHeader != nil {
				tc.changeHeader(req.Header)
			}
			reply := httptest.NewRecorder()
			handler.ServeHTTP(reply, req)
			if reply.Code != tc.status || reply.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status = %d, cache policy = %q, want %d and no-store", reply.Code, reply.Header().Get("Cache-Control"), tc.status)
			}
			if tc.status == http.StatusBadRequest && reply.Body.String() != "invalid CLI sign-in request\n" {
				t.Errorf("unexpected portal error body %q", reply.Body.String())
			}
			if got := len(tc.input) - body.Len(); got != tc.read {
				t.Errorf("read %d bytes, want %d", got, tc.read)
			}
			if body.closed || req.Body != body {
				t.Error("request body must remain available for the caller to close")
			}
		})
	}
}

func TestPortalOAuthExchangeFailureRequiresFreshSignIn(t *testing.T) {
	backend := newBridgeBackend("test-secret-access-token", time.Now().UTC().Add(4*time.Minute))
	backend.exchangeErr = ErrKanameUnavailable
	bridge := newHTTPBridge(t, httpFixtureAPI, backend)
	loopback := "http://127.0.0.1:12345/iori-cli/" + s256("CLI callback")
	request := fmt.Appendf(nil, `{"apiOrigin":%q,"callback":%q,"state":%q,"codeChallenge":%q,"acr":"2"}`,
		httpFixtureAPI, loopback, s256("CLI state"), s256("CLI challenge"))
	created := bridgeRequest(t, bridge.client, http.MethodPost, bridge.server.URL+sessionsPath,
		"application/json", request, http.StatusCreated)
	var session struct{ VerificationURL string }
	if err := json.Unmarshal(created.body, &session); err != nil {
		t.Fatal(err)
	}
	visited := bridgeRequest(t, bridge.browser, http.MethodGet, session.VerificationURL, "", nil, http.StatusSeeOther)
	location, err := url.Parse(visited.header.Get("Location"))
	if err != nil || !isSessionToken(location.Query().Get("state")) {
		t.Fatal("expected a bound OAuth state")
	}
	callback := bridge.server.URL + KanameOAuthCallbackPath + "?" + url.Values{
		"state": {location.Query().Get("state")}, "code": {"kaname-fixture-code"}, "scope": {kanameScope},
	}.Encode()
	lost := bridgeRequest(t, bridge.browser, http.MethodGet, callback, "", nil, http.StatusServiceUnavailable)
	if !bytes.Contains(lost.body, []byte("run iori auth login again")) ||
		bytes.Contains(lost.body, []byte(backend.grant.AccessToken)) || lost.header.Get("Location") != "" {
		t.Fatal("ambiguous exchange must only tell the user to start a fresh sign-in")
	}
	bridgeRequest(t, bridge.browser, http.MethodGet, callback, "", nil, http.StatusNotFound)
	bridgeRequest(t, bridge.browser, http.MethodGet, session.VerificationURL, "", nil, http.StatusNotFound)
	if backend.exchanges.Load() != 1 {
		t.Fatal("rejected callback replay reached the OAuth issuer")
	}
}
