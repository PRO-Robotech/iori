// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/metricsgrant"
)

const browserStorageTestOrigin = "https://private-iori.example.test:8443"

type browserStorageFixture struct {
	mu         sync.Mutex
	now        time.Time
	records    map[string]*browserStorageRecord
	posts      int
	denied     bool
	tamper     bool
	forceLimit bool
}

func (f *browserStorageFixture) execute(_ context.Context, r browserStorageRequest) (browserStorageResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.posts++
	response := browserStorageResponse{Time: f.now}
	if f.denied {
		return response, ErrSessionUnavailable
	}
	switch r.Operation {
	case browserStorageClock:
		return response, nil
	case browserStorageCreate:
		for id, record := range f.records {
			if bytes.Equal(r.Record.Revision, record.Revision) {
				delete(f.records, id)
			}
		}
		if f.forceLimit {
			return response, ErrSessionRateLimited
		}
		f.records[string(r.Record.ID)] = r.Record
		return response, nil
	case browserStorageRead:
		for _, record := range f.records {
			if record.Expires.After(f.now) && record.matches(*r.Lookup) {
				read := *record
				if f.tamper {
					read.Version++
				}
				response.Record = &read
				return response, nil
			}
		}
		return response, ErrSessionNotFound
	case browserStorageWrite, browserStorageDelete:
		id := string(r.Lookup.Hash)
		current := f.records[id]
		if current == nil || current.Version != r.Expected || !current.Expires.After(f.now) {
			return response, errBrowserStorageConflict
		}
		if r.Operation == browserStorageDelete {
			delete(f.records, id)
		} else {
			f.records[id] = r.Record
		}
		return response, nil
	default:
		return response, ErrSessionUnavailable
	}
}

type browserStorageRoundTrip func(*http.Request) (*http.Response, error)

func (f browserStorageRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func browserStorageFixtureTLS(t *testing.T, identity string) *tls.ConnectionState {
	t.Helper()
	uri, err := url.Parse(identity)
	if err != nil {
		t.Fatal(err)
	}
	san, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(identity)}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{
		Raw: []byte(identity), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Extensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san}},
	}
	return &tls.ConnectionState{
		HandshakeComplete: true, Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains: [][]*x509.Certificate{{leaf}},
	}
}

func browserStorageTestProfile() (SessionConfig, PostgresSessionBinding) {
	profile := storageTestScope()
	profile.Configuration.PortalOrigin = "https://console.example.test"
	return profile.Configuration, PostgresSessionBinding{
		InstallationID: profile.InstallationID, Issuer: profile.Issuer, Audience: profile.Audience, ClientID: profile.ClientID,
	}
}

func browserStorageFixtureHandler(t *testing.T) (*browserStorageHandler, *browserStorageFixture) {
	t.Helper()
	config, binding := browserStorageTestProfile()
	scope, err := browserStorageScope(config, binding)
	if err != nil {
		t.Fatal(err)
	}
	database := &browserStorageFixture{now: time.Now().UTC().Truncate(time.Microsecond), records: map[string]*browserStorageRecord{}}
	return &browserStorageHandler{scope: hex.EncodeToString(scope[:]), backend: database}, database
}

func browserStorageFixtureStore(t *testing.T, active string, transport http.RoundTripper) *SessionStore {
	t.Helper()
	config, binding := browserStorageTestProfile()
	sessions, err := NewGatewaySessionStore(config, binding, active, map[string][]byte{
		"prior": bytes.Repeat([]byte{1}, 32), "current": bytes.Repeat([]byte{2}, 32),
	}, browserStorageTestOrigin, transport)
	if err != nil {
		t.Fatal(err)
	}
	return sessions
}

func TestGatewayBrowserStorageSurvivesReplicaChangeAndConcurrentOAuthClaim(t *testing.T) {
	ctx := t.Context()
	handler, database := browserStorageFixtureHandler(t)
	peer := browserStorageFixtureTLS(t, metricsgrant.GatewayCaller)
	var capturedMu sync.Mutex
	var captured [][]byte
	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	wire := browserStorageRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != browserStorageTestOrigin+BrowserSessionStoragePath || r.GetBody != nil ||
			r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			return nil, errors.New("unexpected Gateway storage request")
		}
		body, err := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if err != nil {
			return nil, err
		}
		var operation browserStorageRequest
		if err := json.Unmarshal(body, &operation); err != nil {
			return nil, err
		}
		if operation.Operation == browserStorageWrite && operation.Expected == 1 {
			select {
			case <-release:
			default:
				arrived <- struct{}{}
				select {
				case <-release:
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
			}
		}
		r.TLS, r.Body = peer, io.NopCloser(bytes.NewReader(body))
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, r)
		capturedMu.Lock()
		captured = append(captured, body, bytes.Clone(response.Body.Bytes()))
		capturedMu.Unlock()
		return response.Result(), nil
	})
	first := browserStorageFixtureStore(t, "prior", wire)
	second := browserStorageFixtureStore(t, "current", wire)
	browser := newSessionToken()
	const page = "/console/projects"
	created, err := first.startRevisionSession(ctx, page, "192.0.2.4", browser)
	if err != nil {
		t.Fatal(err)
	}
	id, revision, err := second.findOAuthBrowser(ctx, created.OAuthState)
	if err != nil || !revision || id == "" {
		t.Fatal("second replica could not recover the first replica's browser state", err)
	}
	if _, err := second.claimOAuth(ctx, created.OAuthState, newSessionToken()); !errors.Is(err, ErrSessionNotFound) {
		t.Fatal("another browser could claim the exchange", err)
	}
	type claimResult struct {
		attempt OAuthAttempt
		err     error
	}
	claims := make(chan claimResult, 2)
	for _, replica := range []*SessionStore{first, second} {
		go func() {
			attempt, err := replica.claimOAuth(ctx, created.OAuthState, browser)
			claims <- claimResult{attempt: attempt, err: err}
		}()
	}
	for range 2 {
		select {
		case <-arrived:
		case <-time.After(sessionStorageTimeout):
			close(release)
			t.Fatal("replicas did not race on the same version")
		}
	}
	close(release)
	var winning OAuthAttempt
	winners := 0
	for range 2 {
		claim := <-claims
		if claim.err == nil {
			winning = claim.attempt
			winners++
		} else if !errors.Is(claim.err, ErrSessionNotFound) {
			t.Fatal(claim.err)
		}
	}
	if winners != 1 || winning.SessionID != id || winning.Verifier != created.OAuthVerifier || winning.revisionURL != page {
		t.Fatal("OAuth state was not claimed exactly once")
	}
	retry, err := first.retryOAuth(ctx, winning)
	if err != nil || retry.OAuthState == created.OAuthState || retry.OAuthVerifier == created.OAuthVerifier {
		t.Fatal("OAuth retry did not replace and rotate the authorization request", err)
	}
	if _, err := first.claimOAuth(ctx, created.OAuthState, browser); !errors.Is(err, ErrSessionNotFound) {
		t.Fatal("the consumed state returned after retry", err)
	}
	next, err := second.claimOAuth(ctx, retry.OAuthState, browser)
	if err != nil {
		t.Fatal(err)
	}
	_, binding := browserStorageTestProfile()
	credential := SessionCredential{
		AccessToken: "synthetic-bearer-proof-for-browser-storage", ExpiresAt: database.now.Add(time.Minute),
		Identity: SessionIdentity{ClientID: binding.ClientID, Audience: binding.Audience, SubjectID: "user:qa", ACR: "1"},
	}
	if err := first.authenticate(ctx, winning, credential); !errors.Is(err, ErrSessionNotFound) {
		t.Fatal("an older exchange could authenticate after its retry", err)
	}
	if err := first.authenticate(ctx, next, credential); err != nil {
		t.Fatal(err)
	}
	restarted := browserStorageFixtureStore(t, "current", wire)
	proof, err := restarted.viewRevision(ctx, browser, page)
	if err != nil || proof == "" {
		t.Fatal("restarted Gateway lost the authenticated browser", err)
	}
	if read, err := second.readRevisionCredential(ctx, browser, page, proof); err != nil || read.AccessToken != credential.AccessToken {
		t.Fatal("the browser credential did not survive the replica change", err)
	}
	state, err := restarted.liveRevision(ctx, browser)
	if err != nil {
		t.Fatal(err)
	}
	for _, packet := range captured {
		for _, secret := range []string{id, browser, proof, state.csrf, created.OAuthState, created.OAuthVerifier, retry.OAuthState, retry.OAuthVerifier, credential.AccessToken} {
			if secret == "" || bytes.Contains(packet, []byte(secret)) {
				t.Fatal("private browser state crossed the storage boundary in plaintext")
			}
		}
	}
	if _, err := second.startRevisionSession(ctx, page, "192.0.2.4", browser); err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.readRevisionCredential(ctx, browser, page, proof); !errors.Is(err, ErrSessionNotFound) {
		t.Fatal("a new start retained the previous authenticated browser", err)
	}
}

func TestGatewayBrowserStorageFailsClosed(t *testing.T) {
	ctx := t.Context()
	handler, database := browserStorageFixtureHandler(t)
	peer := browserStorageFixtureTLS(t, metricsgrant.GatewayCaller)
	var disconnected, absentRoute, loseWriteReply bool
	wire := browserStorageRoundTrip(func(r *http.Request) (*http.Response, error) {
		if disconnected {
			return nil, errors.New("storage unavailable")
		}
		r.TLS = peer
		response := httptest.NewRecorder()
		if absentRoute {
			http.NotFound(response, r)
		} else {
			handler.ServeHTTP(response, r)
		}
		if loseWriteReply && response.Code == http.StatusNoContent {
			return nil, errors.New("lost storage write response")
		}
		return response.Result(), nil
	})
	first, second := browserStorageFixtureStore(t, "prior", wire), browserStorageFixtureStore(t, "current", wire)
	browser := newSessionToken()
	created, err := first.startRevisionSession(ctx, "/console", "192.0.2.4", browser)
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(want error) {
		t.Helper()
		if _, _, err := second.findOAuthBrowser(ctx, created.OAuthState); !errors.Is(err, want) {
			t.Fatalf("lookup error = %v, want %v", err, want)
		}
	}
	for _, simulate := range []*bool{&disconnected, &absentRoute, &database.denied, &database.tamper} {
		*simulate = true
		lookup(ErrSessionUnavailable)
		*simulate = false
	}
	loseWriteReply = true
	if _, err := first.claimOAuth(ctx, created.OAuthState, browser); !errors.Is(err, ErrSessionUnavailable) {
		t.Fatal("ambiguous write did not fail closed", err)
	}
	loseWriteReply = false
	lookup(ErrSessionNotFound)
	created, err = first.startRevisionSession(ctx, "/console", "192.0.2.4", browser)
	if err != nil {
		t.Fatal(err)
	}
	database.forceLimit = true
	if _, err := second.startRevisionSession(ctx, "/console", "192.0.2.4", browser); !errors.Is(err, ErrSessionRateLimited) {
		t.Fatal("shared quota denial was lost", err)
	}
	lookup(ErrSessionNotFound)
	database.forceLimit = false
	created, err = first.startRevisionSession(ctx, "/console", "192.0.2.4", browser)
	if err != nil {
		t.Fatal(err)
	}
	database.now = database.now.Add(sessionLifetime)
	lookup(ErrSessionNotFound)
}

func TestGatewayBrowserStorageRejectsStaleClockAndExpiredSealedState(t *testing.T) {
	handler, database := browserStorageFixtureHandler(t)
	peer := browserStorageFixtureTLS(t, metricsgrant.GatewayCaller)
	wire := browserStorageRoundTrip(func(r *http.Request) (*http.Response, error) {
		r.TLS = peer
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Result(), nil
	})
	sessions := browserStorageFixtureStore(t, "current", wire)
	entry := &session{id: newSessionToken(), browserID: newSessionToken(), revisionURL: "/console"}
	entry.beginOAuth()
	for _, tc := range []struct {
		name   string
		clock  time.Duration
		expiry time.Duration
		want   error
	}{
		{"delayed API reply", -6 * time.Second, time.Minute, ErrSessionUnavailable},
		{"fast API clock", 6 * time.Second, time.Minute, ErrSessionUnavailable},
		{"expired state with admitted clock skew", -4 * time.Second, -time.Second, ErrSessionNotFound},
		{"state expires within clock skew", -4 * time.Second, time.Second, ErrSessionNotFound},
		{"live state with admitted clock skew", -4 * time.Second, time.Minute, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Microsecond)
			database.now = now.Add(tc.clock)
			entry.expiresAt = now.Add(tc.expiry)
			record, err := sessions.storage.(*gatewaySessionStorage).seal(entry, 1)
			if err != nil {
				t.Fatal(err)
			}
			database.records[string(record.ID)] = record
			if _, _, err := sessions.findOAuthBrowser(t.Context(), entry.oauthState); !errors.Is(err, tc.want) {
				t.Fatalf("lookup error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestBrowserSessionStorageHandlerRestrictsPeerScopeAndOperations(t *testing.T) {
	handler, database := browserStorageFixtureHandler(t)
	peer := browserStorageFixtureTLS(t, metricsgrant.GatewayCaller)
	validBody := `{"operation":"clock"}`
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
		status int
	}{
		{"no TLS", func(r *http.Request) { r.TLS = nil }, http.StatusForbidden},
		{"another verified role", func(r *http.Request) { r.TLS = browserStorageFixtureTLS(t, metricsgrant.APICaller) }, http.StatusForbidden},
		{"incorrect scope", func(r *http.Request) { r.Header.Set(browserStorageScopeHeader, strings.Repeat("a", 64)) }, http.StatusBadRequest},
		{"ambiguous scope", func(r *http.Request) { r.Header.Add(browserStorageScopeHeader, handler.scope) }, http.StatusBadRequest},
		{"query", func(r *http.Request) { r.URL.RawQuery = "scope=foreign" }, http.StatusNotFound},
		{"case alias", func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader(`{"Operation":"clock"}`)) }, http.StatusBadRequest},
		{"duplicate field", func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader(`{"operation":"write","operation":"clock"}`))
		}, http.StatusBadRequest},
		{"arbitrary operation", func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader(`{"operation":"prune"}`)) }, http.StatusBadRequest},
		{"body scope", func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader(`{"operation":"clock","scope":"foreign"}`))
		}, http.StatusBadRequest},
		{"body limit", func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader(validBody + strings.Repeat(" ", browserStorageBodyLimit)))
		}, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, BrowserSessionStoragePath, strings.NewReader(validBody))
			r.TLS = peer
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set(browserStorageScopeHeader, handler.scope)
			tc.change(r)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.status || database.posts != 0 {
				t.Fatalf("status = %d, want %d, backend calls = %d", w.Code, tc.status, database.posts)
			}
		})
	}
}
