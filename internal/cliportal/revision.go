// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	_ "embed"
	"errors"
	"html/template"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/cliwait"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	revisionCookie     = "__Host-iori-revision"
	revisionViewHeader = "X-Iori-Revision-View"
	revisionScriptPath = "/assets/revision.js"
)

var revisionPath = regexp.MustCompile(`^/environments/(ien-[0-9a-hjkmnp-tv-z]{17})/revisions/([1-9][0-9]{0,18})(/status)?$`)

//go:embed revision.js
var revisionScript string

type revisionRecipientKey struct{}

func revisionRecipient(ctx context.Context) (ioriclient.Credential, error) {
	value, ok := ctx.Value(revisionRecipientKey{}).(ioriclient.Credential)
	if !ok {
		return ioriclient.Credential{}, ErrSessionNotFound
	}
	return value, nil
}

func (h *Handler) serveRevision(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	if r.URL.Path == revisionScriptPath && r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = io.WriteString(w, revisionScript)
		return
	}
	parts := revisionPath.FindStringSubmatch(r.URL.Path)
	if parts == nil {
		http.NotFound(w, r)
		return
	}
	revision, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	path := strings.TrimSuffix(r.URL.Path, parts[3])
	browser := revisionBrowserID(r)
	switch {
	case r.Method == http.MethodGet && parts[3] != "":
		h.readRevision(w, r, browser, path, parts[1], revision)
	case r.Method == http.MethodGet:
		if browser == "" {
			browser = newSessionToken()
			http.SetCookie(w, &http.Cookie{Name: revisionCookie, Value: browser, Path: "/",
				Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		}
		proof, err := h.sessions.viewRevision(r.Context(), browser, path)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		_ = revisionPage.Execute(w, proof)
	case r.Method == http.MethodPost && parts[3] == "":
		h.startRevisionSignIn(w, r, browser, path)
	default:
		http.NotFound(w, r)
	}
}

func (h *Handler) startRevisionSignIn(w http.ResponseWriter, r *http.Request, browserID, path string) {
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || origins[0] != h.origin {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	browser, err := h.sessions.startRevisionSession(r.Context(), path, peer, browserID)
	if err != nil {
		writeSessionError(w, err)
		return
	}
	target, err := h.kaname.BuildAuthorizationURL(browser.OAuthState, s256(browser.OAuthVerifier), browser.ACR)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	writeSessionJSON(w, http.StatusOK, struct {
		AuthorizationURL string `json:"authorizationUrl"`
	}{AuthorizationURL: target})
}

func revisionBrowserID(r *http.Request) string {
	cookies := r.CookiesNamed(revisionCookie)
	if len(cookies) == 1 && isSessionToken(cookies[0].Value) {
		return cookies[0].Value
	}
	return ""
}

func (h *Handler) readRevision(w http.ResponseWriter, r *http.Request, browser, path, environment string, revision int64) {
	proofs := r.Header.Values(revisionViewHeader)
	if len(proofs) != 1 || !isSessionToken(proofs[0]) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	proof := proofs[0]
	credential, err := h.sessions.readRevisionCredential(r.Context(), browser, path, proof)
	if err != nil {
		w.WriteHeader(revisionSessionErrorStatus(err))
		return
	}
	identity, err := h.verify(r.Context(), credential)
	if errors.Is(err, ErrSessionNotFound) || err == nil && identity != credential.Identity {
		h.sessions.closeRevisionSession(r.Context(), browser, path, proof)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx := context.WithValue(r.Context(), revisionRecipientKey{}, ioriclient.Credential{
		Bearer: credential.AccessToken, SubjectID: identity.SubjectID, ClientID: identity.ClientID,
	})
	result, err := cliwait.ReadReady(ctx, h.revisions, environment, revision)
	if result.Status == nil {
		status := revisionErrorStatus(err)
		if status == http.StatusUnauthorized && result.Meta.Challenge.Kind == ioriclient.ChallengeInvalidToken {
			h.sessions.closeRevisionSession(r.Context(), browser, path, proof)
		}
		if (status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable) && result.Meta.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(int64(result.Meta.RetryAfter/time.Second), 10))
		}
		w.WriteHeader(status)
		return
	}
	if _, err := h.sessions.readRevisionCredential(r.Context(), browser, path, proof); err != nil {
		w.WriteHeader(revisionSessionErrorStatus(err))
		return
	}
	writeSessionJSON(w, http.StatusOK, revisionStatusView(result))
}

func revisionSessionErrorStatus(err error) int {
	if errors.Is(err, ErrSessionNotFound) {
		return http.StatusUnauthorized
	}
	return http.StatusServiceUnavailable
}

func revisionErrorStatus(err error) int {
	var remote *ioriclient.APIError
	if errors.As(err, &remote) {
		switch remote.HTTPStatus {
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusTooManyRequests, http.StatusServiceUnavailable:
			return remote.HTTPStatus
		}
	}
	return http.StatusServiceUnavailable
}

type revisionDiagnostic struct {
	Code        string `json:"code"`
	Component   string `json:"component,omitempty"`
	Stage       string `json:"stage,omitempty"`
	Source      string `json:"source,omitempty"`
	NextAction  string `json:"nextAction,omitempty"`
	BindingKind string `json:"bindingKind,omitempty"`
	BindingSlot string `json:"bindingSlot,omitempty"`
}

type revisionDisplay struct {
	Address         [4]string            `json:"address"`
	Revision        string               `json:"revision"`
	DesiredRevision string               `json:"desiredRevision"`
	Generation      string               `json:"generation"`
	EvaluatedAt     string               `json:"evaluatedAt"`
	State           string               `json:"state"`
	Result          string               `json:"result"`
	FreshForMS      int64                `json:"freshForMs,omitempty"`
	Diagnostics     []revisionDiagnostic `json:"diagnostics,omitempty"`
}

func revisionStatusView(result cliwait.Result) revisionDisplay {
	status := result.Status
	address := status.GetAddress()
	view := revisionDisplay{
		Address:  [4]string{address.GetAccountId(), address.GetProjectId(), address.GetApplicationId(), address.GetEnvironmentId()},
		Revision: strconv.FormatInt(status.GetRevision(), 10), DesiredRevision: strconv.FormatInt(status.GetDesiredRevision(), 10),
		Generation:  strconv.FormatInt(status.GetCurrentAssignmentGeneration(), 10),
		EvaluatedAt: status.GetEvaluatedAt().AsTime().Format(time.RFC3339Nano), State: status.GetState(), Result: status.GetResult(),
	}
	if view.Result == "ready" {
		if !time.Now().Before(result.FreshUntil) {
			view.State, view.Result = "stale", "wait"
			return view
		}
		view.FreshForMS = status.GetFreshUntil().AsTime().Sub(status.GetEvaluatedAt().AsTime()).Milliseconds()
	}
	for _, diagnostic := range status.GetDiagnostics() {
		view.Diagnostics = append(view.Diagnostics, revisionDiagnostic{
			Code: diagnostic.GetCode(), Component: diagnostic.GetComponentId(), Stage: diagnostic.GetStage(),
			Source: diagnostic.GetSource(), NextAction: diagnostic.GetNextAction(),
			BindingKind: diagnostic.GetBinding().GetKind(), BindingSlot: diagnostic.GetBinding().GetSlot(),
		})
	}
	return view
}

var revisionPage = template.Must(template.New("revision").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Iori revision status</title></head>
<body><main data-view="{{.}}"><h1>Revision status</h1>
<p role="status" id="notice">{{if .}}Checking revision status…{{else}}Sign in to see deployment status.{{end}}</p>
<dl id="revision-details" hidden></dl><ul id="revision-diagnostics" aria-label="Diagnostics" hidden></ul>
<form method="post"><button type="submit">{{if .}}Sign in again{{else}}Sign in{{end}}</button></form>
<script src="` + revisionScriptPath + `" defer></script></main></body></html>`))
