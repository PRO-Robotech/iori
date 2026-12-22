// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/cliportal/portalroute"
)

type browserReadKey struct{}

// BrowserRead is produced only after the session, path proof and live Kaname
// identity agree. It deliberately contains neither the token nor the cookie.
type BrowserRead struct {
	Page      portalroute.Route
	Identity  SessionIdentity
	ExpiresAt time.Time
	AsOf      time.Time
	Cursor    string
}

// VerifiedBrowserRead checks that the local SDK uses the exact credential
// selected by the browser session. HTTP headers cannot populate this context.
func VerifiedBrowserRead(ctx context.Context, bearer string) (BrowserRead, bool) {
	read, ok := ctx.Value(browserReadKey{}).(BrowserRead)
	recipient, err := revisionRecipient(ctx)
	if !ok || err != nil || bearer == "" || !sameSecret(recipient.Bearer, bearer) || !time.Now().Before(read.ExpiresAt) {
		return BrowserRead{}, false
	}
	return read, true
}
