// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ioricred"
)

const (
	kanameFixtureClient   = "oic-fixture"
	kanameFixtureSecret   = "test+secret:%"
	kanameFixtureAudience = "https://iori.example"
	kanameFixtureCallback = "https://portal.example" + KanameOAuthCallbackPath
	kanameFixtureCode     = "authorization-code"
	kanameFixtureVerifier = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"
)

func TestKanameOAuthAuthorizationURL(t *testing.T) {
	backend, fixture := newKanameOAuthFixture(t)
	challengeHash := sha256.Sum256([]byte(kanameFixtureVerifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeHash[:])
	state := "opaque-state-generated-by-portal"
	target, err := backend.BuildAuthorizationURL(state, challenge, "2")
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := url.Parse(target)
	want := url.Values{
		"response_type": {"code"}, "client_id": {kanameFixtureClient}, "redirect_uri": {kanameFixtureCallback},
		"scope": {"openid"}, "state": {state}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"acr_values": {"2"},
	}
	if err != nil || endpoint.Scheme+"://"+endpoint.Host != fixture.config.Origin ||
		endpoint.Path != kanameAuthorizePath || !reflect.DeepEqual(endpoint.Query(), want) {
		t.Fatal("authorization URL did not preserve the pinned origin and OAuth parameters")
	}
	withoutACR, err := backend.BuildAuthorizationURL(state, challenge, "")
	if err != nil || strings.Contains(withoutACR, "acr_values") {
		t.Fatal("optional ACR was not omitted")
	}
	for _, input := range []struct{ state, challenge, acr string }{
		{"short", challenge, "1"}, {state, challenge + "=", "1"}, {state, challenge, "1 2"}, {state, challenge, "0"},
	} {
		if target, err := backend.BuildAuthorizationURL(input.state, input.challenge, input.acr); target != "" || !errors.Is(err, ErrInvalidCredential) {
			t.Fatal("malformed authorization request produced a destination")
		}
	}
}

func TestKanameOAuthLoginURL(t *testing.T) {
	backend, fixture := newKanameOAuthFixture(t)
	proof := sha256.Sum256([]byte(kanameFixtureVerifier))
	authorization, err := backend.BuildAuthorizationURL("opaque-state-generated-by-portal", base64.RawURLEncoding.EncodeToString(proof[:]), "2")
	if err != nil {
		t.Fatal(err)
	}
	login, err := backend.BuildLoginURL(authorization)
	if err != nil {
		t.Fatal(err)
	}
	destination, err := url.Parse(login)
	if err != nil || destination.Scheme+"://"+destination.Host != fixture.config.Origin || destination.Path != "/login" ||
		!reflect.DeepEqual(destination.Query(), url.Values{"returnTo": {strings.TrimPrefix(authorization, fixture.config.Origin)}}) {
		t.Fatal("console login did not preserve the exact relative authorization request")
	}
	for _, invalid := range []string{
		strings.Replace(authorization, fixture.config.Origin, "https://foreign.example", 1),
		strings.Replace(authorization, kanameAuthorizePath, "/iam/v1/other", 1),
		strings.Replace(authorization, url.QueryEscape(kanameFixtureCallback), url.QueryEscape("https://foreign.example/callback"), 1),
		authorization + "&state=changed", authorization + "#elsewhere",
	} {
		if target, err := backend.BuildLoginURL(invalid); target != "" || !errors.Is(err, ErrInvalidCredential) {
			t.Fatal("console login accepted a changed authorization request")
		}
	}
}

func TestKanameOAuthExchangeAndReverify(t *testing.T) {
	backend, fixture := newKanameOAuthFixture(t)
	bearer, expires := fixture.token(t, nil)
	fixture.expectBearer.Store(&bearer)
	fixture.reply.Store(&kanameOAuthReply{status: http.StatusOK, body: kanameTokenJSON(t, bearer)})
	grant, err := backend.Exchange(t.Context(), kanameFixtureCode, kanameFixtureVerifier, "2")
	want := Identity{
		SubjectID: "user:fixture-user", AccountID: "fixture-account", ClientID: kanameFixtureClient, Audience: kanameFixtureAudience,
		ACR: "3", ExpiresAt: expires,
	}
	if err != nil || grant.AccessToken != bearer || grant.Identity != want || fixture.exchanges.Load() != 1 ||
		fixture.introspections.Load() != 1 || fixture.revocations.Load() != 1 {
		t.Fatalf("exchange did not return the confirmed exact identity: %v", err)
	}
	verified, err := backend.Verify(t.Context(), bearer, "")
	if err != nil || verified != want || fixture.introspections.Load() != 2 || fixture.revocations.Load() != 2 {
		t.Fatalf("verification did not recheck current admission and preserve actual ACR: %v", err)
	}
	fixture.revoked.Store(true)
	if verified, err := backend.Verify(t.Context(), bearer, "2"); verified != (Identity{}) || !errors.Is(err, ErrInvalidCredential) {
		t.Fatal("a separately revoked token was accepted")
	}
	fixture.revoked.Store(false)
	fixture.revocationUnavailable.Store(true)
	if verified, err := backend.Verify(t.Context(), bearer, "2"); verified != (Identity{}) || !errors.Is(err, ErrKanameUnavailable) {
		t.Fatal("unavailable revocation authority was accepted")
	}
	fixture.revocationUnavailable.Store(false)
	fixture.active.Store(false)
	if verified, err := backend.Verify(t.Context(), bearer, "2"); verified != (Identity{}) || !errors.Is(err, ErrInvalidCredential) {
		t.Fatal("issuer-inactive token was accepted")
	}
}

func TestKanameOAuthExchangeRefusals(t *testing.T) {
	backend, fixture := newKanameOAuthFixture(t)
	for _, test := range []struct {
		name  string
		reply kanameOAuthReply
		err   error
	}{
		{"rejected code", kanameOAuthReply{http.StatusBadRequest, `{"error":"invalid_grant"}`, false}, ErrInvalidCredential},
		{"rejected client", kanameOAuthReply{http.StatusUnauthorized, `{"error":"invalid_client"}`, false}, ErrKanameUnavailable},
		{"redirect", kanameOAuthReply{http.StatusTemporaryRedirect, ``, false}, ErrKanameUnavailable},
		{"duplicate token", kanameOAuthReply{http.StatusOK, `{"access_token":"one","access_token":"two","token_type":"Bearer","expires_in":10}`, false}, ErrKanameUnavailable},
		{"contradictory reply", kanameOAuthReply{http.StatusOK, `{"access_token":"one","error":"invalid_grant","token_type":"Bearer","expires_in":10}`, false}, ErrKanameUnavailable},
		{"response lost", kanameOAuthReply{0, ``, true}, ErrKanameUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture.reply.Store(&test.reply)
			before := fixture.exchanges.Load()
			grant, err := backend.Exchange(t.Context(), kanameFixtureCode, kanameFixtureVerifier, "1")
			if grant != (AccessGrant{}) || !errors.Is(err, test.err) || fixture.exchanges.Load() != before+1 ||
				fixture.redirects.Load() != 0 || fixture.introspections.Load() != 0 {
				t.Fatalf("refused exchange escaped its one authorized request: %v", err)
			}
		})
	}
}

func TestKanameOAuthRejectsForeignCredentialBeforeAdmission(t *testing.T) {
	backend, fixture := newKanameOAuthFixture(t)
	for _, test := range []struct {
		name   string
		claims map[string]any
	}{
		{"issuer", map[string]any{"iss": "https://external.example"}},
		{"audience", map[string]any{"aud": []string{"https://external.example"}}},
		{"extra audience", map[string]any{"aud": []string{kanameFixtureAudience, "https://external.example"}}},
		{"client", map[string]any{"client_id": "foreign-client"}},
		{"subject", map[string]any{"sub": "foreign-user"}},
		{"service identity", map[string]any{"kaname_principal_type": "service_account"}},
		{"assurance", map[string]any{"acr": "1"}},
		{"expiration", map[string]any{"exp": time.Now().Unix() - 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			bearer, _ := fixture.token(t, test.claims)
			if identity, err := backend.Verify(t.Context(), bearer, "2"); identity != (Identity{}) || !errors.Is(err, ErrInvalidCredential) {
				t.Fatal("credential outside the exact OAuth profile was accepted")
			}
		})
	}
	if fixture.introspections.Load() != 0 || fixture.revocations.Load() != 0 {
		t.Fatal("invalid local credentials reached an upstream authority")
	}
}

func TestKanameOAuthRejectsForeignCallbackAndAuthorityConfiguration(t *testing.T) {
	_, fixture := newKanameOAuthFixture(t)
	for _, test := range []struct {
		name   string
		mutate func(*KanameConfig)
	}{
		{"cleartext callback", func(c *KanameConfig) { c.RedirectURI = "http://portal.example" + KanameOAuthCallbackPath }},
		{"callback query", func(c *KanameConfig) { c.RedirectURI += "?code=foreign" }},
		{"callback path", func(c *KanameConfig) { c.RedirectURI += "/foreign" }},
		{"origin mismatch", func(c *KanameConfig) { c.Origin = "https://external.example" }},
		{"audience mismatch", func(c *KanameConfig) { c.LiveAdmission.Audience = "https://external.example" }},
		{"service identity", func(c *KanameConfig) {
			c.LiveAdmission.ServiceAccountClients = map[string]string{"credential": "account"}
		}},
		{"insecure TLS", func(c *KanameConfig) { c.TLSConfig = &tls.Config{InsecureSkipVerify: true} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			configuration := fixture.config
			test.mutate(&configuration)
			if backend, err := NewKaname(configuration); err == nil {
				_ = backend.Close()
				t.Fatal("invalid authority configuration was accepted")
			}
		})
	}
}

type kanameOAuthReply struct {
	status int
	body   string
	drop   bool
}

type kanameOAuthFixture struct {
	iamv1.UnimplementedInternalSessionRevocationsServiceServer
	t                     *testing.T
	config                KanameConfig
	private               ed25519.PrivateKey
	reply                 atomic.Pointer[kanameOAuthReply]
	expectBearer          atomic.Pointer[string]
	expectVerifier        atomic.Pointer[string]
	active                atomic.Bool
	revoked               atomic.Bool
	revocationUnavailable atomic.Bool
	exchanges             atomic.Int32
	redirects             atomic.Int32
	introspections        atomic.Int32
	revocations           atomic.Int32
}

func newKanameOAuthFixture(t *testing.T) (*Kaname, *kanameOAuthFixture) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(directory, "kaname-signing.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicKey}), 0600); err != nil {
		t.Fatal(err)
	}
	fixture := &kanameOAuthFixture{t: t, private: private}
	fixture.active.Store(true)
	publicServer := httptest.NewTLSServer(http.HandlerFunc(fixture.exchange))
	t.Cleanup(publicServer.Close)
	clientCert, clientCAs := kanamePortalTestClientCert(t)
	grpcServer := grpc.NewServer()
	iamv1.RegisterInternalSessionRevocationsServiceServer(grpcServer, fixture)
	privateServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			grpcServer.ServeHTTP(w, r)
			return
		}
		fixture.introspect(w, r)
	}))
	privateServer.EnableHTTP2 = true
	privateServer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs}
	privateServer.StartTLS()
	t.Cleanup(privateServer.Close)
	t.Cleanup(grpcServer.Stop)
	publicRoots := x509.NewCertPool()
	publicRoots.AddCert(publicServer.Certificate())
	privateRoots := x509.NewCertPool()
	privateRoots.AddCert(privateServer.Certificate())
	fixture.config = KanameConfig{
		Origin: publicServer.URL, RedirectURI: kanameFixtureCallback, ClientID: kanameFixtureClient, ClientSecret: kanameFixtureSecret,
		TLSConfig: &tls.Config{RootCAs: publicRoots}, Timeout: 4 * time.Second,
		TokenProfile: ioricred.Config{
			Issuer: publicServer.URL, Audience: kanameFixtureAudience, PortalClientID: kanameFixtureClient,
			Keys: []ioricred.KeyConfig{{ID: "fixture", Algorithm: "EdDSA", PEMFile: keyPath}},
		},
		LiveAdmission: access.KanameConfig{
			IntrospectionURL: privateServer.URL + kanameIntrospectionPath, IAMAddress: privateServer.Listener.Addr().String(),
			Issuer: publicServer.URL, Audience: kanameFixtureAudience, PortalClientID: kanameFixtureClient,
			TLSConfig: &tls.Config{RootCAs: privateRoots, Certificates: []tls.Certificate{clientCert}}, Timeout: 3 * time.Second,
		},
	}
	backend, err := NewKaname(fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	return backend, fixture
}

func (f *kanameOAuthFixture) exchange(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/unexpected-redirect" {
		f.redirects.Add(1)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	f.exchanges.Add(1)
	client, secret, authenticated := r.BasicAuth()
	verifier := kanameFixtureVerifier
	if pinned := f.expectVerifier.Load(); pinned != nil {
		verifier = *pinned
	}
	want := url.Values{
		"grant_type": {"authorization_code"}, "code": {kanameFixtureCode},
		"code_verifier": {verifier}, "redirect_uri": {kanameFixtureCallback},
	}
	if r.Method != http.MethodPost || r.URL.Path != kanameTokenPath || r.URL.RawQuery != "" || r.TLS == nil ||
		len(r.TLS.PeerCertificates) != 0 || !authenticated || client != url.QueryEscape(kanameFixtureClient) ||
		secret != url.QueryEscape(kanameFixtureSecret) || r.ParseForm() != nil || !reflect.DeepEqual(r.PostForm, want) {
		f.t.Error("token request left the pinned authorization code and Basic client authentication contract")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	reply := f.reply.Load()
	if reply == nil {
		f.t.Error("unexpected token exchange")
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if reply.drop {
		connection, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			f.t.Error("could not drop the exchange response")
			return
		}
		_ = connection.Close()
		return
	}
	if reply.status == http.StatusTemporaryRedirect {
		w.Header().Set("Location", "/unexpected-redirect")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(reply.status)
	_, _ = io.WriteString(w, reply.body)
}

func (f *kanameOAuthFixture) introspect(w http.ResponseWriter, r *http.Request) {
	f.introspections.Add(1)
	bearer := f.expectBearer.Load()
	if r.Method != http.MethodPost || r.URL.Path != kanameIntrospectionPath || len(r.TLS.VerifiedChains) == 0 ||
		bearer == nil || r.ParseForm() != nil || r.PostForm.Get("token") != *bearer || r.Header.Get("Authorization") != "" {
		f.t.Error("introspection did not receive the exact bearer from the authenticated client")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]bool{"active": f.active.Load()})
}

func (f *kanameOAuthFixture) IsRevoked(_ context.Context, request *iamv1.IsRevokedRequest) (*iamv1.IsRevokedResponse, error) {
	f.revocations.Add(1)
	if request.GetTokenJti() != "fixture-jti" {
		f.t.Error("revocation authority did not receive the exact token JTI")
		return nil, status.Error(codes.InvalidArgument, "unexpected token")
	}
	if f.revocationUnavailable.Load() {
		return nil, status.Error(codes.Unavailable, "revocation authority unavailable")
	}
	return &iamv1.IsRevokedResponse{Revoked: f.revoked.Load()}, nil
}

func (f *kanameOAuthFixture) token(t *testing.T, overrides map[string]any) (string, time.Time) {
	t.Helper()
	now := time.Now().Unix()
	expires := time.Unix(now+300, 0).UTC()
	claims := map[string]any{
		"iss": f.config.Origin, "aud": []string{kanameFixtureAudience}, "sub": "fixture-user", "jti": "fixture-jti",
		"iat": now - 5, "nbf": now - 5, "exp": expires.Unix(), "kaname_principal_type": "user", "kaname_principal_id": "fixture-user",
		"kaname_active_account": "fixture-account", "client_id": kanameFixtureClient, "acr": "3", "auth_time": now - 10,
	}
	for key, value := range overrides {
		claims[key] = value
	}
	encodedClaims, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	material := enc.EncodeToString([]byte(`{"typ":"at+jwt","alg":"EdDSA","kid":"fixture"}`)) + "." + enc.EncodeToString(encodedClaims)
	return material + "." + enc.EncodeToString(ed25519.Sign(f.private, []byte(material))), expires
}

func kanameTokenJSON(t *testing.T, bearer string) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"access_token": bearer, "token_type": "Bearer", "expires_in": 300, "scope": "openid", "refresh_token": "discarded-refresh",
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func kanamePortalTestClientCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: private}, pool
}
