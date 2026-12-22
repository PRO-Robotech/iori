// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"html/template"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	loginPath     = "/cli/v1"
	sessionsPath  = loginPath + "/sessions"
	browserCookie = "__Host-iori-cli-"
)

type Handler struct {
	origin        string
	sessions      *SessionStore
	kaname        Backend
	revisions     *ioriclient.Client
	embeddedReads bool
	browserOnly   bool
}

type kanameBrowserLogin interface {
	BuildLoginURL(authorizationURL string) (string, error)
}

type cliSessionClient interface {
	cliSessionClient() (issuer, audience, clientID, redirectURI string)
}

// NewHandler serves the CLI bridge and revision links on the configured HTTPS origin.
func NewHandler(origin string, sessions *SessionStore, kaname Backend, apiOrigin string, apiRoots *x509.CertPool) (*Handler, error) {
	handler, err := NewLoginHandler(origin, sessions, kaname)
	if err != nil {
		return nil, err
	}
	if _, ok := sessions.apiOrigins[apiOrigin]; !ok {
		return nil, errors.New("portal requires an exact configured Iori API origin")
	}
	revisions, err := ioriclient.New(ioriclient.Config{Origin: apiOrigin, Roots: apiRoots, Credentials: revisionRecipient})
	if err != nil {
		return nil, err
	}
	handler.revisions = revisions
	return handler, nil
}

// NewLoginHandler only serves browser sign-in and the CLI credential exchange.
func NewLoginHandler(origin string, sessions *SessionStore, kaname Backend) (*Handler, error) {
	return newLoginHandler(origin, sessions, kaname, false)
}

func newLoginHandler(origin string, sessions *SessionStore, kaname Backend, browserOnly bool) (*Handler, error) {
	canonical, err := ioriclient.NormalizeOrigin(origin)
	if err != nil || canonical != origin || sessions == nil || sessions.storage == nil || sessions.portalOrigin != origin || kaname == nil {
		return nil, errors.New("portal requires an exact HTTPS origin, session store and Kaname backend")
	}
	handler := &Handler{origin: canonical, sessions: sessions, kaname: kaname, browserOnly: browserOnly}
	binding := sessions.binding
	client, pinned := kaname.(cliSessionClient)
	if binding != nil && !pinned {
		return nil, errors.New("durable portal sessions require a pinned Kaname OAuth client")
	}
	if pinned && (browserOnly || binding != nil) {
		issuer, audience, clientID, redirectURI := client.cliSessionClient()
		if redirectURI != origin+handler.oauthCallbackPath() {
			return nil, errors.New("portal origin differs from the Kaname OAuth callback")
		}
		if binding != nil && (issuer != binding.Issuer || audience != binding.Audience || clientID != binding.ClientID) {
			return nil, errors.New("durable portal session binding differs from the Kaname OAuth client")
		}
	}
	return handler, nil
}

func (h *Handler) oauthCallbackPath() string {
	if h.browserOnly {
		return BrowserOAuthCallbackPath
	}
	return KanameOAuthCallbackPath
}

func (h *Handler) CloseIdleConnections() {
	if h.revisions != nil {
		h.revisions.CloseIdleConnections()
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	formAction := "'self' http://127.0.0.1:*"
	if h.browserOnly {
		formAction = "'self'"
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action "+formAction+"; base-uri 'none'; frame-ancestors 'none'")
	if requestHTTPSOrigin(r) != h.origin || r.URL.RawPath != "" {
		writeSessionError(w, ErrSessionNotFound)
		return
	}
	if r.URL.Path == h.oauthCallbackPath() && r.Method == http.MethodGet {
		h.oauthCallback(w, r)
		return
	}
	browserPath := h.servesBrowserPath(r.URL.Path)
	if h.browserOnly && (!browserPath || r.URL.Path == BrowserOAuthCallbackPath) {
		writeSessionError(w, ErrSessionNotFound)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeSessionError(w, ErrInvalidSessionRequest)
		return
	}
	if browserPath {
		h.serveBrowser(w, r)
		return
	}
	if r.URL.Path == sessionsPath && r.Method == http.MethodPost {
		h.create(w, r)
		return
	}
	resource, ok := strings.CutPrefix(r.URL.Path, sessionsPath+"/")
	id, action, _ := strings.Cut(resource, ":")
	if !ok || !isSessionToken(id) {
		writeSessionError(w, ErrSessionNotFound)
		return
	}
	switch {
	case resource == id && r.Method == http.MethodGet:
		h.browser(w, r, id)
	case action == "approve" && r.Method == http.MethodPost:
		h.approve(w, r, id)
	case action == "redeem" && r.Method == http.MethodPost:
		h.redeem(w, r, id)
	default:
		writeSessionError(w, ErrSessionNotFound)
	}
}

func requestHTTPSOrigin(r *http.Request) string {
	if r.TLS == nil {
		return ""
	}
	origin, err := ioriclient.NormalizeOrigin("https://" + r.Host)
	if err != nil {
		return ""
	}
	return origin
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request) {
	form, err := readSessionJSON(w, r, "apiOrigin", "callback", "state", "codeChallenge", "acr")
	if err != nil {
		writeSessionError(w, err)
		return
	}
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || net.ParseIP(peer) == nil {
		writeSessionError(w, ErrInvalidSessionRequest)
		return
	}
	created, err := h.sessions.createSession(r.Context(), SessionRequest{
		APIOrigin: form["apiOrigin"], Callback: form["callback"], State: form["state"],
		CodeChallenge: form["codeChallenge"], ACR: form["acr"],
	}, peer)
	if err != nil {
		writeSessionError(w, err)
		return
	}
	writeSessionJSON(w, http.StatusCreated, struct {
		SessionID       string    `json:"sessionId"`
		VerificationURL string    `json:"verificationUrl"`
		UserCode        string    `json:"userCode"`
		ExpiresAt       time.Time `json:"expiresAt"`
	}{created.SessionID, created.VerificationURL, created.UserCode, created.ExpiresAt.UTC()})
}

func (h *Handler) browser(w http.ResponseWriter, r *http.Request, id string) {
	browser, err := h.sessions.openBrowser(r.Context(), id, browserID(r, id))
	if err != nil {
		writeSessionError(w, err)
		return
	}
	if browser.Authenticated {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = approvalPage.Execute(w, browserApproval{
			Action: sessionsPath + "/" + id + ":approve", APIOrigin: browser.APIOrigin, UserCode: browser.UserCode,
			SubjectID: browser.SubjectID, AccountID: browser.AccountID, CSRF: browser.CSRF,
		})
		return
	}
	target, err := h.kaname.BuildAuthorizationURL(browser.OAuthState, s256(browser.OAuthVerifier), browser.ACR)
	if err != nil {
		writeSessionError(w, ErrSessionUnavailable)
		return
	}
	writeBrowserCookie(w, id, browser.BrowserID, browser.ExpiresAt, 0)
	redirectWithoutBody(w, target)
}

func (h *Handler) oauthCallback(w http.ResponseWriter, r *http.Request) {
	query, err := readOAuthCallback(r.URL.RawQuery)
	if err != nil {
		writeSessionError(w, err)
		return
	}
	state := query.Get("state")
	id, revision, err := h.sessions.findOAuthBrowser(r.Context(), state)
	if err != nil {
		writeSessionError(w, err)
		return
	}
	if revision && h.revisions == nil || h.browserOnly && !revision {
		writeSessionError(w, ErrSessionNotFound)
		return
	}
	binding := browserID(r, id)
	if revision {
		binding = revisionBrowserID(r)
	}
	attempt, err := h.sessions.claimOAuth(r.Context(), state, binding)
	if err != nil {
		writeSessionError(w, err)
		return
	}
	if query.Has("error") {
		if login, ok := h.kaname.(kanameBrowserLogin); ok && query.Get("error") == "login_required" {
			h.restartBrowserLogin(r.Context(), w, login, attempt)
			return
		}
		h.sessions.failOAuth(r.Context(), attempt)
		clearCLIOAuthCookie(w, attempt)
		if query.Get("error") == "insufficient_user_authentication" {
			if revision {
				http.Error(w, "Raise your authentication level in Kaname and reopen the Iori page.", http.StatusUnauthorized)
				return
			}
			http.Error(w, "Raise your authentication level in Kaname and start a new Iori CLI sign-in.", http.StatusUnauthorized)
			return
		}
		writeSessionError(w, ErrSessionNotFound)
		return
	}
	grant, err := h.kaname.Exchange(r.Context(), query.Get("code"), attempt.Verifier, attempt.ACR)
	if err != nil {
		h.sessions.failOAuth(r.Context(), attempt)
		clearCLIOAuthCookie(w, attempt)
		failure := backendError(err)
		if errors.Is(failure, ErrSessionUnavailable) {
			if revision {
				http.Error(w, "Sign-in authority unavailable. Reopen the Iori page to try again.", http.StatusServiceUnavailable)
				return
			}
			http.Error(w, "CLI sign-in authority unavailable. Stop the waiting CLI command and run iori auth login again with the same options.", http.StatusServiceUnavailable)
			return
		}
		writeSessionError(w, failure)
		return
	}
	if err := h.sessions.authenticate(r.Context(), attempt, SessionCredential{
		AccessToken: grant.AccessToken, Identity: sessionIdentity(grant.Identity), ExpiresAt: grant.Identity.ExpiresAt,
	}); err != nil {
		h.sessions.failOAuth(r.Context(), attempt)
		clearCLIOAuthCookie(w, attempt)
		writeSessionError(w, err)
		return
	}
	if attempt.revisionURL != "" {
		redirectWithoutBody(w, attempt.revisionURL)
		return
	}
	redirectWithoutBody(w, sessionsPath+"/"+id)
}

func (h *Handler) restartBrowserLogin(ctx context.Context, w http.ResponseWriter, login kanameBrowserLogin, attempt OAuthAttempt) {
	browser, err := h.sessions.retryOAuth(ctx, attempt)
	if err != nil {
		clearCLIOAuthCookie(w, attempt)
		writeSessionError(w, err)
		return
	}
	authorization, err := h.kaname.BuildAuthorizationURL(browser.OAuthState, s256(browser.OAuthVerifier), browser.ACR)
	if err != nil {
		writeSessionError(w, ErrSessionUnavailable)
		return
	}
	location, err := login.BuildLoginURL(authorization)
	if err != nil {
		writeSessionError(w, ErrSessionUnavailable)
		return
	}
	redirectWithoutBody(w, location)
}

func clearCLIOAuthCookie(w http.ResponseWriter, attempt OAuthAttempt) {
	if attempt.revisionURL == "" {
		writeBrowserCookie(w, attempt.SessionID, "", time.Unix(1, 0), -1)
	}
}

func (h *Handler) approve(w http.ResponseWriter, r *http.Request, id string) {
	form, err := readApproval(w, r)
	if err != nil {
		writeSessionError(w, err)
		return
	}
	target, err := h.sessions.Approve(r.Context(), id, browserID(r, id), form.Get("csrf"), form.Get("decision") == "approve", h.verify)
	if err != nil {
		writeSessionError(w, err)
		return
	}
	writeBrowserCookie(w, id, "", time.Unix(1, 0), -1)
	if target == "" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("Iori CLI sign-in declined.\n"))
		return
	}
	redirectWithoutBody(w, target)
}

func (h *Handler) redeem(w http.ResponseWriter, r *http.Request, id string) {
	form, err := readSessionJSON(w, r, "code", "codeVerifier")
	if err != nil || form["code"] == "" || form["codeVerifier"] == "" {
		writeSessionError(w, ErrInvalidSessionRequest)
		return
	}
	grant, err := h.sessions.Redeem(r.Context(), id, form["code"], form["codeVerifier"], h.verify)
	if err != nil {
		writeSessionError(w, err)
		return
	}
	writeSessionJSON(w, http.StatusOK, struct {
		AccessToken string    `json:"accessToken"`
		ExpiresAt   time.Time `json:"expiresAt"`
	}{grant.AccessToken, grant.ExpiresAt.UTC()})
}

func (h *Handler) verify(ctx context.Context, credential SessionCredential) (SessionIdentity, error) {
	identity, err := h.kaname.Verify(ctx, credential.AccessToken, credential.Identity.ACR)
	if err != nil {
		return SessionIdentity{}, backendError(err)
	}
	if !identity.ExpiresAt.Equal(credential.ExpiresAt) {
		return SessionIdentity{}, ErrSessionNotFound
	}
	return sessionIdentity(identity), nil
}

func sessionIdentity(identity Identity) SessionIdentity {
	return SessionIdentity{SubjectID: identity.SubjectID, ClientID: identity.ClientID,
		AccountID: identity.AccountID, Audience: identity.Audience, ACR: identity.ACR}
}

func backendError(err error) error {
	if errors.Is(err, ErrInvalidCredential) {
		return ErrSessionNotFound
	}
	return ErrSessionUnavailable
}

func browserID(r *http.Request, id string) string {
	cookies := r.CookiesNamed(browserCookie + id)
	if len(cookies) != 1 {
		return ""
	}
	return cookies[0].Value
}

func writeBrowserCookie(w http.ResponseWriter, id, value string, expires time.Time, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: browserCookie + id, Value: value, Path: "/", Expires: expires,
		MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func redirectWithoutBody(w http.ResponseWriter, location string) {
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusSeeOther)
}

func writeSessionJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeSessionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalidSessionRequest):
		http.Error(w, "invalid CLI sign-in request", http.StatusBadRequest)
	case errors.Is(err, ErrSessionRateLimited):
		w.Header().Set("Retry-After", strconv.Itoa(int(SessionCreateRetryAfter/time.Second)))
		http.Error(w, "CLI sign-in rate limited", http.StatusTooManyRequests)
	case errors.Is(err, ErrSessionUnavailable):
		http.Error(w, "CLI sign-in authority unavailable", http.StatusServiceUnavailable)
	default:
		http.Error(w, "CLI sign-in session unavailable", http.StatusNotFound)
	}
}

type browserApproval struct {
	Action, APIOrigin, UserCode, SubjectID, AccountID, CSRF string
}

var approvalPage = template.Must(template.New("approval").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Iori CLI sign-in</title></head>
<body><main><h1>Sign in to the Iori CLI</h1>
<p>Approve only if this code matches the code in your terminal.</p>
<p>Code <strong>{{.UserCode}}</strong></p>
<dl><dt>Account identity</dt><dd>{{.SubjectID}}</dd>
{{if .AccountID}}<dt>Account</dt><dd>{{.AccountID}}</dd>{{end}}
<dt>Iori API</dt><dd>{{.APIOrigin}}</dd></dl>
<form method="post" action="{{.Action}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button name="decision" value="deny">Decline</button>
<button name="decision" value="approve">Approve</button>
</form></main></body></html>`))
