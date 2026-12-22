// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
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

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	revisionTestOrigin = "https://portal.test"
	revisionTestEnv    = "ien-00000000000000001"
	revisionTestPath   = "/environments/" + revisionTestEnv + "/revisions/7"
)

type revisionTestAuthority struct {
	expires  time.Time
	unusable atomic.Bool
}

func (a *revisionTestAuthority) BuildAuthorizationURL(state, challenge, acr string) (string, error) {
	if acr != "1" {
		return "", ErrInvalidCredential
	}
	return "https://kaname.test/iam/v1/authorize?" + url.Values{"state": {state}, "challenge": {challenge}}.Encode(), nil
}

func (a *revisionTestAuthority) Exchange(_ context.Context, code, verifier, acr string) (AccessGrant, error) {
	subject, challenge, _ := strings.Cut(code, ".")
	if challenge != s256(verifier) || acr != "1" || subject != "qa" && subject != "other" {
		return AccessGrant{}, ErrInvalidCredential
	}
	bearer := "test-bearer-" + subject
	return AccessGrant{AccessToken: bearer, Identity: a.identity(subject)}, nil
}

func (a *revisionTestAuthority) Verify(_ context.Context, bearer, acr string) (Identity, error) {
	if a.unusable.Load() {
		return Identity{}, ErrKanameUnavailable
	}
	subject, ok := strings.CutPrefix(bearer, "test-bearer-")
	if !ok || acr != "1" || subject != "qa" && subject != "other" {
		return Identity{}, ErrInvalidCredential
	}
	return a.identity(subject), nil
}

func (a *revisionTestAuthority) identity(subject string) Identity {
	return Identity{SubjectID: "user:" + subject, AccountID: "acc-test", ClientID: "portal", Audience: "iori", ACR: "1", ExpiresAt: a.expires}
}

func revisionTestStatus(desired int64, fresh time.Duration) []byte {
	evaluated := time.Now().UTC()
	status := &ioriv1.RevisionStatus{
		Address: &ioriv1.EnvironmentAddress{AccountId: "acc-test", ProjectId: "prj-test",
			ApplicationId: "iap-00000000000000001", EnvironmentId: revisionTestEnv},
		Revision: proto.Int64(7), DesiredRevision: proto.Int64(desired), CurrentAssignmentGeneration: proto.Int64(2),
		EvaluatedAt: timestamppb.New(evaluated), PendingRouteRetirements: proto.Int32(0),
		State: "partial", Result: "wait", NextAction: "wait",
		Diagnostics: []*ioriv1.Diagnostic{{Code: "BINDING_NOT_AVAILABLE", ComponentId: proto.String("worker"),
			Binding: &ioriv1.DiagnosticBinding{Kind: "config", Slot: "protected-slot"}}},
	}
	if desired != 7 {
		status.State, status.Result, status.NextAction = "superseded", "superseded", "inspect_desired_revision"
		status.Diagnostics = nil
	}
	if fresh != 0 {
		digest := "sha256:" + strings.Repeat("a", 64)
		observation := &ioriv1.UserObservation{
			SpecRevision: 7, AssignmentGeneration: 2, ReportOperationId: "ior00000000000000001",
			ReportRequestId: "74965bbc-2bd3-47d7-9904-9aae23d2c501", ObservedAt: status.EvaluatedAt, ReceivedAt: status.EvaluatedAt,
			ReadyComponents: []string{"worker"}, Components: []*ioriv1.ComponentStatus{
				{ComponentId: "worker", Kind: "worker", State: "ready", ExpectedImageDigest: digest,
					ObservedImages: []*ioriv1.ObservedImage{{ImageDigest: digest, RuntimeImageDigest: digest}}},
			},
		}
		status.State, status.Result, status.NextAction = "ready", "ready", "none"
		status.Diagnostics = nil
		status.FreshUntil, status.LastObservation, status.LastVerified = timestamppb.New(evaluated.Add(fresh)), observation, observation
	}
	raw, err := (protojson.MarshalOptions{EmitDefaultValues: true}).Marshal(status)
	if err != nil {
		panic(err)
	}
	return raw
}

func TestRevisionLinkReadsWithCurrentRecipientAccess(t *testing.T) {
	var calls, arm atomic.Int32
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/iori/v1/environments/"+revisionTestEnv+"/status?revision=7" {
			t.Errorf("portal sent a different operation or revision: %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") == "Bearer test-bearer-other" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"code":5,"message":"hidden environment","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"TARGET_NOT_FOUND"}]}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-bearer-qa" {
			t.Error("portal used something other than the recipient's bearer credential")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch arm.Load() {
		case 1:
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"code":7,"message":"hidden policy detail","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"FORBIDDEN_ACTION"}]}`)
		case 2:
			_, _ = w.Write(revisionTestStatus(8, 0))
		case 3:
			_, _ = w.Write(revisionTestStatus(7, time.Nanosecond))
		case 4:
			_, _ = w.Write(revisionTestStatus(7, time.Minute))
		case 5:
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"code":14,"message":"hidden owner detail","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"DEPENDENCY_UNAVAILABLE"}]}`)
		case 6:
			w.Header().Set("Location", "/changed-target")
			w.WriteHeader(http.StatusSeeOther)
		case 7:
			w.Header().Set("WWW-Authenticate", `Bearer realm="iori", error="invalid_token"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"code":16,"message":"token invalid","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"AUTHN_REQUIRED"}]}`)
		default:
			_, _ = w.Write(revisionTestStatus(7, 0))
		}
	}))
	t.Cleanup(api.Close)
	apiRoots := x509.NewCertPool()
	apiRoots.AddCert(api.Certificate())
	store, err := NewSessionStore(SessionConfig{PortalOrigin: revisionTestOrigin, APIOrigins: []string{api.URL}, AllowedACRs: []string{"3", "1"}})
	if err != nil {
		t.Fatal(err)
	}
	authority := &revisionTestAuthority{expires: time.Now().Add(5 * time.Minute)}
	h, err := NewHandler(revisionTestOrigin, store, authority, api.URL, apiRoots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.CloseIdleConnections)

	request := func(jar *cookiejar.Jar, method, path, proof string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, revisionTestOrigin+path, nil)
		req.Header.Set("Origin", revisionTestOrigin)
		if proof != "" {
			req.Header.Set(revisionViewHeader, proof)
		}
		for _, cookie := range jar.Cookies(req.URL) {
			req.AddCookie(cookie)
		}
		reply := httptest.NewRecorder()
		h.ServeHTTP(reply, req)
		jar.SetCookies(req.URL, reply.Result().Cookies())
		if reply.Code != want || reply.Header().Get("Cache-Control") != "no-store" || reply.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("unexpected %s response on %s: %d, wanted %d", method, path, reply.Code, want)
		}
		return reply
	}
	viewPattern := regexp.MustCompile(`data-view="([A-Za-z0-9_-]{43})"`)
	proof := func(jar *cookiejar.Jar) string {
		t.Helper()
		page := request(jar, http.MethodGet, revisionTestPath, "", http.StatusOK).Body.String()
		match := viewPattern.FindStringSubmatch(page)
		if len(match) != 2 || strings.Contains(page, "test-bearer") || strings.Contains(page, revisionTestEnv) {
			t.Fatal("revision HTML had no browser binding or exposed protected values")
		}
		return match[1]
	}
	signIn := func(jar *cookiejar.Jar, subject string) string {
		t.Helper()
		request(jar, http.MethodGet, revisionTestPath, "", http.StatusOK)
		started := request(jar, http.MethodPost, revisionTestPath, "", http.StatusOK)
		var body struct {
			AuthorizationURL string `json:"authorizationUrl"`
		}
		if err := json.Unmarshal(started.Body.Bytes(), &body); err != nil || started.Header().Get("Location") != "" {
			t.Fatal("sign-in must return the authorization URL without redirecting the request")
		}
		location, err := url.Parse(body.AuthorizationURL)
		if err != nil || location.Host != "kaname.test" || strings.Contains(location.String(), revisionTestEnv) {
			t.Fatal("OAuth state escaped the configured login or included the environment")
		}
		query := location.Query()
		callback := KanameOAuthCallbackPath + "?" + url.Values{"state": {query.Get("state")}, "code": {subject + "." + query.Get("challenge")}}.Encode()
		finished := request(jar, http.MethodGet, callback, "", http.StatusSeeOther)
		if finished.Header().Get("Location") != revisionTestPath {
			t.Fatal("OAuth callback did not return to the credential-free canonical link")
		}
		if len(finished.Result().Cookies()) != 0 {
			t.Fatal("OAuth callback replaced the stable browser cookie")
		}
		return proof(jar)
	}
	check := func(reply *httptest.ResponseRecorder, state, result, desired string) {
		t.Helper()
		var view revisionDisplay
		if err := json.Unmarshal(reply.Body.Bytes(), &view); err != nil || view.Revision != "7" || view.DesiredRevision != desired ||
			view.Address[3] != revisionTestEnv || view.State != state || view.Result != result || view.Generation != "2" ||
			strings.Contains(reply.Body.String(), "lastVerified") || strings.Contains(reply.Body.String(), "ior00000000000000001") ||
			strings.Contains(reply.Body.String(), "test-bearer") || (view.FreshForMS > 0) != (result == "ready") {
			t.Fatalf("unexpected protected display: %+v, decode %v", view, err)
		}
	}
	deny := func(jar *cookiejar.Jar, binding string, status int) *httptest.ResponseRecorder {
		t.Helper()
		reply := request(jar, http.MethodGet, revisionTestPath+"/status", binding, status)
		if reply.Body.Len() != 0 {
			t.Fatal("refusal retained protected data")
		}
		return reply
	}

	qa, _ := cookiejar.New(nil)
	other, _ := cookiejar.New(nil)
	firstPage := request(qa, http.MethodGet, revisionTestPath, "", http.StatusOK)
	cookies := firstPage.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != revisionCookie || !cookies[0].Secure || !cookies[0].HttpOnly ||
		cookies[0].Path != "/" || cookies[0].Domain != "" || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatal("revision browser cookie lost its host or browser constraints")
	}
	preview := firstPage.Body.String()
	unknown := request(qa, http.MethodGet, strings.Replace(revisionTestPath, revisionTestEnv, "ien-00000000000000002", 1), "", http.StatusOK).Body.String()
	if preview != unknown || !strings.Contains(preview, "Войти через Kaname") || calls.Load() != 0 {
		t.Fatal("public preview distinguished existence or made an upstream request")
	}
	request(qa, http.MethodGet, revisionTestPath+"?revision=8", "", http.StatusBadRequest)
	request(qa, http.MethodPost, strings.Replace(revisionTestPath, "/7", "/07", 1), "", http.StatusNotFound)
	foreign := httptest.NewRequest(http.MethodPost, revisionTestOrigin+revisionTestPath, nil)
	foreign.Header.Set("Origin", "null")
	foreign.AddCookie(cookies[0])
	foreignReply := httptest.NewRecorder()
	h.ServeHTTP(foreignReply, foreign)
	if foreignReply.Code != http.StatusForbidden {
		t.Fatal("opaque browser origin started sign-in")
	}
	qaProof := signIn(qa, "qa")
	otherProof := signIn(other, "other")
	deny(other, qaProof, http.StatusUnauthorized)
	if calls.Load() != 0 {
		t.Fatal("another browser reused the recipient's view binding")
	}
	partial := request(qa, http.MethodGet, revisionTestPath+"/status", qaProof, http.StatusOK)
	check(partial, "partial", "wait", "7")
	if !strings.Contains(partial.Body.String(), "protected-slot") {
		t.Fatal("authorized revision lost its permitted diagnostic")
	}
	deny(other, otherProof, http.StatusNotFound)
	arm.Store(1)
	deny(qa, proof(qa), http.StatusForbidden)
	arm.Store(2)
	check(request(qa, http.MethodGet, revisionTestPath+"/status", qaProof, http.StatusOK), "superseded", "superseded", "8")
	arm.Store(3)
	check(request(qa, http.MethodGet, revisionTestPath+"/status", qaProof, http.StatusOK), "stale", "wait", "7")
	arm.Store(4)
	check(request(qa, http.MethodGet, revisionTestPath+"/status", qaProof, http.StatusOK), "ready", "ready", "7")
	arm.Store(5)
	if retry := deny(qa, qaProof, http.StatusServiceUnavailable).Header().Get("Retry-After"); retry != "7" {
		t.Fatalf("portal lost Retry-After: %q", retry)
	}
	arm.Store(6)
	deny(qa, qaProof, http.StatusServiceUnavailable)
	authority.unusable.Store(true)
	deny(qa, qaProof, http.StatusServiceUnavailable)
	authority.unusable.Store(false)
	arm.Store(7)
	deny(qa, qaProof, http.StatusUnauthorized)
	arm.Store(0)
	deny(qa, qaProof, http.StatusUnauthorized)
	newProof := signIn(qa, "other")
	deny(qa, qaProof, http.StatusUnauthorized)
	deny(qa, newProof, http.StatusNotFound)
	if calls.Load() != 10 {
		t.Fatalf("expected ten exact authorized upstream attempts, got %d", calls.Load())
	}
}

func TestRevisionSignInSupersedesTheBrowserExchange(t *testing.T) {
	store, err := NewSessionStore(SessionConfig{
		PortalOrigin: revisionTestOrigin, APIOrigins: []string{"https://api.test"}, AllowedACRs: []string{"3", "2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	browser := newSessionToken()
	begin := func() OAuthAttempt {
		t.Helper()
		pending, err := store.startRevision(revisionTestPath, "127.0.0.1", browser)
		if err != nil || pending.ACR != "2" {
			t.Fatalf("incorrect revision authentication policy: %v, ACR %q", err, pending.ACR)
		}
		if _, err := store.ClaimOAuth(pending.OAuthState, newSessionToken()); !errors.Is(err, ErrSessionNotFound) {
			t.Fatal("an unrelated browser claimed the revision OAuth state")
		}
		attempt, err := store.ClaimOAuth(pending.OAuthState, browser)
		if err != nil {
			t.Fatal(err)
		}
		return attempt
	}
	login := func(attempt OAuthAttempt, subject string) error {
		identity := SessionIdentity{SubjectID: subject, AccountID: "acc-test", ClientID: "portal", Audience: "iori", ACR: "2"}
		return store.Authenticate(attempt, SessionCredential{Identity: identity, AccessToken: "token", ExpiresAt: time.Now().Add(time.Minute)})
	}

	expiring := begin()
	if err := login(expiring, "user:original"); err != nil {
		t.Fatal(err)
	}
	priorProof := store.revisionView(browser, revisionTestPath)
	if priorProof == "" {
		t.Fatal("initial browser proof missing")
	}
	delayed := begin()
	if _, ok := store.revisionCredential(browser, revisionTestPath, priorProof); ok {
		t.Fatal("prior viewer survived the new sign-in")
	}
	current := begin()
	if err := login(current, "user:current"); err != nil {
		t.Fatal(err)
	}
	if err := login(delayed, "user:delayed"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("superseded OAuth exchange returned %v", err)
	}
	store.closeRevision(browser, revisionTestPath, priorProof)
	currentProof := store.revisionView(browser, revisionTestPath)
	cred, ok := store.revisionCredential(browser, revisionTestPath, currentProof)
	if !ok || currentProof == priorProof || cred.Identity.SubjectID != "user:current" {
		t.Fatal("late authentication or revocation changed the current viewer")
	}
}
