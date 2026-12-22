// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"net/http"
	"testing"
	"time"
)

// NewTestConsole shares the same OAuth fixture and revision data with the
// external Gateway test, without importing Gateway into the portal.
func NewTestConsole(t *testing.T, origin string, transport http.RoundTripper) (http.Handler, []byte) {
	t.Helper()
	sessions, err := NewSessionStore(SessionConfig{
		PortalOrigin: origin, APIOrigins: []string{origin}, AllowedACRs: []string{"1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewEmbeddedHandler(origin, sessions, &revisionTestAuthority{expires: time.Now().Add(5 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	login, err := NewPublicLogin(h)
	if err != nil {
		t.Fatal(err)
	}
	login, err = login.WithLocalReads(func(target string) (http.RoundTripper, error) {
		if target != origin {
			t.Fatalf("wrong console origin %q", target)
		}
		return transport, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return login.Mount(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("a browser read called the network API %q", r.URL.Path)
		w.WriteHeader(http.StatusBadGateway)
	}), nil), revisionTestStatus(7, 0)
}
