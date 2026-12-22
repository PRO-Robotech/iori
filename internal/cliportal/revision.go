// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	_ "embed"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/cliportal/portalroute"
	"github.com/PRO-Robotech/iori/internal/cliwait"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	revisionCookie     = "__Host-iori-revision"
	revisionViewHeader = portalroute.ViewHeader
	revisionScriptPath = portalroute.RevisionScriptPath
)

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

func (h *Handler) servesBrowserPath(path string) bool {
	return h.revisions != nil && (path == revisionScriptPath || path == portalroute.ScriptPath || path == portalroute.StylePath ||
		strings.HasPrefix(path, "/environments/") || h.embeddedReads && (path == "/console" || strings.HasPrefix(path, "/console/")))
}

func (h *Handler) serveBrowser(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	route, ok := portalroute.Match(r.Method, r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	browser := revisionBrowserID(r)
	switch route.Name {
	case portalroute.Script, portalroute.RevisionScript:
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		if route.Name == portalroute.Script {
			if h.embeddedReads {
				_, _ = io.WriteString(w, diagnosticsScript+"\n")
			}
			_, _ = io.WriteString(w, consoleScript)
		} else {
			_, _ = io.WriteString(w, revisionScript)
		}
	case portalroute.Style:
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		_, _ = io.WriteString(w, consoleStyle)
	case portalroute.Catalog, portalroute.Status:
		h.readBrowser(w, r, browser, route)
	case portalroute.View, portalroute.RevisionView:
		if browser == "" {
			browser = newSessionToken()
			http.SetCookie(w, &http.Cookie{Name: revisionCookie, Value: browser, Path: "/",
				Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		}
		proof, err := h.sessions.viewRevision(r.Context(), browser, route.Page)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		_ = consolePage.Execute(w, struct {
			View, Scope, Title string
			Embedded           bool
		}{proof, route.Scope, browserTitle(route), h.embeddedReads})
	case portalroute.SignIn, portalroute.RevisionSignIn:
		h.startRevisionSignIn(w, r, browser, route.Page)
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

func (h *Handler) readBrowser(w http.ResponseWriter, r *http.Request, browser string, route portalroute.Route) {
	path := route.Page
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
	if err := h.verifyBrowserCredential(r.Context(), browser, path, proof, credential); err != nil {
		w.WriteHeader(revisionSessionErrorStatus(err))
		return
	}
	identity := credential.Identity
	ctx := context.WithValue(r.Context(), revisionRecipientKey{}, ioriclient.Credential{
		Bearer: credential.AccessToken, SubjectID: identity.SubjectID, ClientID: identity.ClientID,
	})
	read := BrowserRead{Page: route, Identity: identity, ExpiresAt: credential.ExpiresAt,
		AsOf: time.Now().UTC(), Cursor: r.Header.Get(portalroute.CursorHeader)}
	ctx = context.WithValue(ctx, browserReadKey{}, read)
	var view any
	var meta ioriclient.ResponseMeta
	if route.Name == portalroute.Catalog {
		values := r.Header.Values(portalroute.CursorHeader)
		if len(values) > 1 || len(values) == 1 && (!route.AcceptsCursor() || !ioriclient.ValidPageToken(values[0])) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		cursor := read.Cursor
		switch route.Scope {
		case "projects", "applications", "environments":
			view, meta, err = h.catalog(ctx, route, cursor)
		case "events", "application-logs", "build-logs", "ingress-logs", "database-logs":
			view, meta, err = h.diagnosticLogs(ctx, route, read.AsOf, cursor)
		case "metrics", "resources", "database-status", "database-metrics":
			view, meta, err = h.statistics(ctx, route, read.AsOf)
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
	} else {
		result, readErr := cliwait.ReadReady(ctx, h.revisions, route.ID, route.Revision)
		meta, err = result.Meta, readErr
		// A terminal or waiting revision is a valid view, even when it is not ready.
		if result.Status != nil {
			view, err = revisionStatusView(result), nil
		}
	}
	if err != nil {
		continuation := route.AcceptsCursor() && r.Header.Get(portalroute.CursorHeader) != ""
		status := browserErrorStatus(err, continuation)
		if status == http.StatusUnauthorized && meta.Challenge.Kind == ioriclient.ChallengeInvalidToken {
			h.sessions.closeRevisionSession(r.Context(), browser, path, proof)
		}
		if (status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable) && meta.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(int64(meta.RetryAfter/time.Second), 10))
		}
		w.WriteHeader(status)
		return
	}
	if h.browserOnly {
		if err := h.verifyBrowserCredential(r.Context(), browser, path, proof, credential); err != nil {
			w.WriteHeader(revisionSessionErrorStatus(err))
			return
		}
	}
	// Check the browser binding after all upstream calls, including verification.
	current, err := h.sessions.readRevisionCredential(r.Context(), browser, path, proof)
	if err != nil {
		w.WriteHeader(revisionSessionErrorStatus(err))
		return
	}
	if h.browserOnly && (current.Identity != identity || !current.ExpiresAt.Equal(credential.ExpiresAt) ||
		!sameSecret(current.AccessToken, credential.AccessToken)) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	writeSessionJSON(w, http.StatusOK, view)
}

func (h *Handler) verifyBrowserCredential(ctx context.Context, browser, path, proof string, credential SessionCredential) error {
	identity, err := h.verify(ctx, credential)
	if errors.Is(err, ErrSessionNotFound) || err == nil && identity != credential.Identity {
		h.sessions.closeRevisionSession(ctx, browser, path, proof)
		return ErrSessionNotFound
	}
	return err
}

func revisionSessionErrorStatus(err error) int {
	if errors.Is(err, ErrSessionNotFound) {
		return http.StatusUnauthorized
	}
	return http.StatusServiceUnavailable
}

func browserErrorStatus(err error, continuation bool) int {
	switch {
	case errors.Is(err, ioriclient.ErrDatabaseOrderNotFound):
		return http.StatusNotFound
	case errors.Is(err, errBrowserDatabaseRestricted):
		return http.StatusForbidden
	}
	var remote *ioriclient.APIError
	if errors.As(err, &remote) {
		switch remote.HTTPStatus {
		case http.StatusBadRequest:
			if continuation && remote.Reason == "INVALID_CURSOR" {
				return http.StatusBadRequest
			}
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
	NextAction      string               `json:"nextAction"`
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
		NextAction: status.GetNextAction(),
	}
	if view.Result == "ready" {
		if !time.Now().Before(result.FreshUntil) {
			view.State, view.Result, view.NextAction = "stale", "wait", "wait"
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
