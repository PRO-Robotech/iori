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

// PublicLogin mounts the two CLI audiences on the API's existing HTTPS listener.
// The Vault origin serves sign-in only.
type PublicLogin struct {
	primary *Handler
	vault   *Handler
}

func NewPublicLogin(primary, vault *Handler) (*PublicLogin, error) {
	if primary == nil || !isCanonicalHTTPSOrigin(primary.origin) ||
		(vault != nil && (!isCanonicalHTTPSOrigin(vault.origin) || vault.origin == primary.origin || vault.revisions != nil)) {
		return nil, errors.New("public CLI login requires a primary handler and a distinct login-only Vault origin")
	}
	return &PublicLogin{primary: primary, vault: vault}, nil
}

func (c *PublicLogin) Mount(api http.Handler, accepting func() bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := requestHTTPSOrigin(r)
		signIn := r.URL.Path == loginPath || strings.HasPrefix(r.URL.Path, loginPath+"/")
		var login *Handler
		switch {
		case origin == c.primary.origin:
			if !signIn && !c.primary.servesRevisionPath(r.URL.Path) {
				api.ServeHTTP(w, r)
				return
			}
			login = c.primary
		case c.vault != nil && origin == c.vault.origin && signIn:
			login = c.vault
		default:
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
// function handles both login scopes, with at most one batch per call.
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
