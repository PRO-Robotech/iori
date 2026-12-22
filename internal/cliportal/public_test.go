// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPublicCLILoginIsolation(t *testing.T) {
	const primaryOrigin = "https://iori.example.test"
	const vaultOrigin = "https://vault-login.example.test:8445"
	const registrationOrigin = "https://registration-login.example.test"
	expires := time.Now().Add(4 * time.Minute)
	primaryBackend, vaultBackend := newBridgeBackend("fixture-primary", expires), newBridgeBackend("fixture-vault", expires)
	vaultBackend.grant.Identity.ClientID, vaultBackend.grant.Identity.Audience = "fixture-vault-client", "https://vault.example.test"
	registrationBackend := newBridgeBackend("fixture-registration", expires)
	registrationBackend.grant.Identity.ClientID = "fixture-registration-client"
	registrationBackend.grant.Identity.Audience = "https://kaname.portal.test"
	newStore := func(origin string) *SessionStore {
		t.Helper()
		store, err := NewSessionStore(SessionConfig{PortalOrigin: origin, APIOrigins: []string{primaryOrigin}, AllowedACRs: []string{"2"}})
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	primary, err := NewHandler(primaryOrigin, newStore(primaryOrigin), primaryBackend, primaryOrigin, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(primary.CloseIdleConnections)
	vault, err := NewLoginHandler(vaultOrigin, newStore(vaultOrigin), vaultBackend)
	if err != nil {
		t.Fatal(err)
	}
	registration, err := NewLoginHandler(registrationOrigin, newStore(registrationOrigin), registrationBackend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewPublicLogin(primary, vault, registration, vault); err == nil {
		t.Fatal("duplicate login-only origin was accepted")
	}
	login, err := NewPublicLogin(primary, vault, registration)
	if err != nil {
		t.Fatal(err)
	}
	accepting := true
	handler := login.Mount(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/iori/v1/applications" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}), func() bool { return accepting })
	request := func(method, target, body string, cookie *http.Cookie, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Forwarded-Host", "iori.example.test")
		r.Header.Set("Forwarded", "host=iori.example.test;proto=https")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s returned %d, want %d", method, r.URL.Path, w.Code, want)
		}
		return w
	}
	request(http.MethodGet, primaryOrigin+"/iori/v1/applications", "", nil, http.StatusNoContent)
	request(http.MethodGet, primaryOrigin+revisionScriptPath, "", nil, http.StatusOK)
	request(http.MethodGet, primaryOrigin+"/console", "", nil, http.StatusNotFound)
	for _, path := range []string{"/iori/v1/applications", "/operations/test", revisionScriptPath, "/console", "/assets/console.js", "/assets/console.css",
		"/environments/ien-00000000000000000/revisions/1", "/cli/v10/sessions", "/cli/v1/unknown"} {
		request(http.MethodGet, vaultOrigin+path, "", nil, http.StatusNotFound)
		request(http.MethodGet, registrationOrigin+path, "", nil, http.StatusNotFound)
	}
	request(http.MethodGet, "https://other.example.test/iori/v1/applications", "", nil, http.StatusNotFound)
	request(http.MethodPost, "https://other.example.test"+sessionsPath, "", nil, http.StatusNotFound)
	request(http.MethodPost, "http://iori.example.test"+sessionsPath, "", nil, http.StatusNotFound)
	request(http.MethodPost, vaultOrigin+"/cli/v1/%73essions", "", nil, http.StatusNotFound)
	for _, pair := range [][2]string{{primaryOrigin, registrationOrigin}, {vaultOrigin, primaryOrigin}, {registrationOrigin, vaultOrigin}} {
		origin, other := pair[0], pair[1]
		data := fmt.Sprintf(`{"apiOrigin":%q,"callback":%q,"state":%q,"codeChallenge":%q,"acr":"2"}`,
			primaryOrigin, "http://127.0.0.1:12345/iori-cli/"+s256("callback"), s256("state"), s256("challenge"))
		created := request(http.MethodPost, origin+sessionsPath, data, nil, http.StatusCreated)
		var session struct{ VerificationURL string }
		if err := json.Unmarshal(created.Body.Bytes(), &session); err != nil || !strings.HasPrefix(session.VerificationURL, origin+sessionsPath+"/") {
			t.Fatal("verification URL does not belong to the selected origin")
		}
		browser := request(http.MethodGet, session.VerificationURL, "", nil, http.StatusSeeOther)
		authorize, err := url.Parse(browser.Header().Get("Location"))
		cookies := browser.Result().Cookies()
		if err != nil || authorize.Host != "kaname.portal.test" || len(cookies) != 1 {
			t.Fatal("missing the Kaname ceremony or its browser binding")
		}
		callback := KanameOAuthCallbackPath + "?" + url.Values{
			"state": {authorize.Query().Get("state")}, "code": {"kaname-fixture-code"},
		}.Encode()
		request(http.MethodGet, other+callback, "", cookies[0], http.StatusNotFound)
		accepting = false
		request(http.MethodGet, origin+callback, "", cookies[0], http.StatusServiceUnavailable)
		accepting = true
		request(http.MethodGet, origin+callback, "", cookies[0], http.StatusSeeOther)
		request(http.MethodGet, origin+callback, "", cookies[0], http.StatusNotFound)
	}
	if primaryBackend.exchanges.Load() != 1 || vaultBackend.exchanges.Load() != 1 || registrationBackend.exchanges.Load() != 1 {
		t.Fatal("the authorization code reached the wrong client or was exchanged more than once")
	}
}
