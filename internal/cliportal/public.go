// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
)

// PublicLogin mounts CLI audiences on the API's existing HTTPS listener.
// Additional origins serve sign-in only.
type PublicLogin struct {
	primary   *Handler
	loginOnly map[string]*Handler
}

func NewPublicLogin(primary *Handler, additional ...*Handler) (*PublicLogin, error) {
	if primary == nil || !isCanonicalHTTPSOrigin(primary.origin) {
		return nil, errors.New("public CLI login requires a primary HTTPS handler")
	}
	login := &PublicLogin{primary: primary, loginOnly: make(map[string]*Handler, len(additional))}
	for _, handler := range additional {
		if handler == nil {
			continue
		}
		if !isCanonicalHTTPSOrigin(handler.origin) || handler.origin == primary.origin ||
			handler.revisions != nil || handler.embeddedReads || login.loginOnly[handler.origin] != nil {
			return nil, errors.New("CLI sign-in requires distinct HTTPS origins for login-only handlers")
		}
		login.loginOnly[handler.origin] = handler
	}
	return login, nil
}

func (c *PublicLogin) Mount(api http.Handler, accepting func() bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := requestHTTPSOrigin(r)
		signIn := r.URL.Path == loginPath || strings.HasPrefix(r.URL.Path, loginPath+"/")
		var login *Handler
		switch {
		case origin == c.primary.origin:
			if !signIn && !c.primary.servesBrowserPath(r.URL.Path) {
				api.ServeHTTP(w, r)
				return
			}
			login = c.primary
		case signIn:
			login = c.loginOnly[origin]
		}
		if login == nil {
			w.Header().Set("Cache-Control", "no-store")
			writeSessionError(w, ErrSessionNotFound)
			return
		}
		if accepting != nil && !accepting() {
			w.Header().Set("Cache-Control", "no-store")
			writeSessionError(w, ErrSessionUnavailable)
			return
		}
		// Bound the backend checks within the public listener's write timeout.
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		login.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RunCleanup prunes expired rows on the serving API lifecycle. The PostgreSQL
// function handles every login scope, with at most one batch per call.
func (c *PublicLogin) RunCleanup(ctx context.Context) {
	if c.primary.sessions.binding == nil {
		return
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = c.primary.sessions.PruneExpired(ctx)
		}
	}
}
