// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package access

import (
	"context"
	"regexp"
	"strings"
)

var browserOAuthClientID = regexp.MustCompile(`^oic-[0-9a-hjkmnp-tv-z]{17}$`)

type browserReadKey struct{}

type browserReadAdmission struct {
	clientID string
}

// WithBrowserRead selects browser credential admission for one read attempt.
// The API must first verify the Gateway mTLS caller and admit the exact read.
// ClientID must match the browser client configured on the authority.
func WithBrowserRead(ctx context.Context, clientID string) context.Context {
	return context.WithValue(ctx, browserReadKey{}, &browserReadAdmission{clientID: clientID})
}

func browserReadFromContext(ctx context.Context) *browserReadAdmission {
	admission, _ := ctx.Value(browserReadKey{}).(*browserReadAdmission)
	return admission
}

func browserReadQuestion(object, relation string) bool {
	kind, id, found := strings.Cut(object, ":")
	if !found || !canonicalID.MatchString(id) {
		return false
	}
	switch kind {
	case "project":
		// The catalog checks editor when reading the caller's own application draft.
		return relation == "viewer" || relation == "v_get" || relation == "editor"
	case "iori_application":
		return relation == "v_readapplication" || relation == "v_listenvironments" || relation == "v_readdraft"
	case "iori_environment":
		switch relation {
		case "v_readenvironment", "v_readenvironmentsummary", "v_readspechistory", "v_readrevisionstatus",
			"v_readaudit", "v_readingresslogs", "v_readbuildlogs", "v_readapplicationlogs", "v_readdatabaselogs":
			return true
		}
	}
	return false
}
