//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc"

	"github.com/PRO-Robotech/iori/internal/cliportal"
)

const fixturePortalVerifier = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"

func TestInstalledCLIPortalReloadsKanameTrust(t *testing.T) {
	for _, role := range []string{"primary", "vault", "registration"} {
		t.Run(role, func(t *testing.T) { checkPortalKanameTrust(t, role) })
	}
}

func checkPortalKanameTrust(t *testing.T, role string) {
	t.Helper()
	first, next, client := createKanamePKI(t, 500), createKanamePKI(t, 510), createKanamePKI(t, 520)
	rotatedClient := testServiceIdentity(t, client.directory, client.ca, client.key, "replacement", kindKanameAPIEdgeURI,
		x509.ExtKeyUsageClientAuth, 521, nil)
	first.identity, next.identity = client.identity, rotatedClient
	projection := kanameTLSProjection(t)
	projection.publish(first, 1, false)
	clientTrust, err := LoadRoots(client.ca)
	if err != nil {
		t.Fatal(err)
	}
	revocation := &portalTLSRevocation{jti: "session-" + role}
	rpc := grpc.NewServer()
	iamv1.RegisterInternalSessionRevocationsServiceServer(rpc, revocation)
	t.Cleanup(rpc.Stop)

	var publicTLS, privateTLS atomic.Pointer[tls.Config]
	var exchangeCalls, jwksCalls, introspectionCalls, privateSerial atomic.Int64
	var exchangeBlock atomic.Pointer[portalTLSBarrier]
	var replies atomic.Pointer[portalTLSReplies]
	publicPeer := portalTLSPeer(t, &publicTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		exchangeCalls.Add(1)
		if len(r.TLS.PeerCertificates) != 0 || r.URL.Path != "/iam/v1/token" || r.Method != http.MethodPost {
			t.Error("OAuth exchange used an unexpected identity, method or path")
		}
		id, secret, ok := r.BasicAuth()
		if !ok || id != "oic-"+role || secret != "client-secret-"+role || r.FormValue("code_verifier") != fixturePortalVerifier {
			t.Error("OAuth exchange lost the assigned confidential client or PKCE")
		}
		exchangeBlock.Load().wait(r.Context())
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(replies.Load().exchange)
	}))
	privatePeer := portalTLSPeer(t, &privateTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/kaname/jwks.json" {
			jwksCalls.Add(1)
			if len(r.TLS.PeerCertificates) != 0 || r.Header.Get("Authorization") != "" || r.Method != http.MethodGet {
				t.Error("JWKS read carried credentials or used the wrong method")
			}
			w.Header().Set("Content-Type", "application/jwk-set+json")
			_, _ = w.Write(replies.Load().jwks)
			return
		}
		if len(r.TLS.PeerCertificates) != 1 || len(r.TLS.VerifiedChains) != 1 {
			t.Error("private Kaname call reached a handler without verified mTLS")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			revocation.serial.Store(r.TLS.PeerCertificates[0].SerialNumber.Int64())
			rpc.ServeHTTP(w, r)
			return
		}
		introspectionCalls.Add(1)
		privateSerial.Store(r.TLS.PeerCertificates[0].SerialNumber.Int64())
		if r.URL.Path != "/internal/tokens/introspect" || r.Method != http.MethodPost || r.FormValue("token") != replies.Load().bearer {
			t.Error("introspection lost the exact human bearer or used the wrong method")
		}
		_, _ = io.WriteString(w, `{"active":true}`)
	}))
	install := func(pki kanameTestPKI, version int64, uri string) {
		server := pki.server(t, version, uri)
		server.ClientAuth = tls.VerifyClientCertIfGiven
		server.ClientCAs = clientTrust
		publicTLS.Store(server.Clone())
		privateTLS.Store(server)
	}
	install(first, 501, kindKanameServerURI)
	issuer := publicPeer.URL
	audience := map[string]string{"primary": "https://iori.test", "vault": "https://bao.test:8200", "registration": issuer}[role]
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bearer, jwks := portalTLSJWT(t, key, issuer, audience, "oic-"+role, revocation.jti)
	exchangeReply, err := json.Marshal(map[string]any{"access_token": bearer, "token_type": "Bearer", "expires_in": 300})
	if err != nil {
		t.Fatal(err)
	}
	replies.Store(&portalTLSReplies{bearer: bearer, jwks: jwks, exchange: exchangeReply})

	profile := PortalKaname{
		Origin: issuer, Issuer: issuer, Audience: audience, OAuthCAFile: projection.files.CAFile, UseIssuerJWKS: true,
		IntrospectionURL: privatePeer.URL + "/internal/tokens/introspect", IAMAddress: privatePeer.Listener.Addr().String(),
		InspectionTLS: projection.files, Timeout: Duration(4 * time.Second),
	}
	backend, err := profile.openClient("https://"+role+".login.test"+cliportal.KanameOAuthCallbackPath,
		portalOAuthClient{id: "oic-" + role, secret: []byte("client-secret-" + role)}, portalTLSProfile{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	exchange := func() (cliportal.AccessGrant, error) {
		return backend.Exchange(t.Context(), "code", fixturePortalVerifier, "2")
	}
	checkGrant := func(serial int64) {
		t.Helper()
		grant, err := exchange()
		if err != nil || grant.AccessToken != bearer || grant.Identity.Audience != audience ||
			privateSerial.Load() != serial || revocation.serial.Load() != serial {
			t.Fatalf("grant audience=%q, introspection client=%d, revocation client=%d, error=%v",
				grant.Identity.Audience, privateSerial.Load(), revocation.serial.Load(), err)
		}
	}
	checkDenied := func(want error) {
		t.Helper()
		grant, err := exchange()
		if !errors.Is(err, want) || grant != (cliportal.AccessGrant{}) {
			t.Fatalf("exchange expected %v and an empty grant, got %v (grant issued: %t)", want, err, grant.AccessToken != "")
		}
	}

	checkGrant(520)
	crossAudience := issuer
	if role == "registration" {
		crossAudience = "https://iori.test"
	}
	wrongAudience, _ := portalTLSJWT(t, key, issuer, crossAudience, "oic-"+role, revocation.jti)
	if id, err := backend.Verify(t.Context(), wrongAudience, "2"); !errors.Is(err, cliportal.ErrInvalidCredential) || id != (cliportal.Identity{}) {
		t.Fatalf("token for another portal audience passed verification: %v", err)
	}
	revocation.revoked.Store(true)
	checkDenied(cliportal.ErrInvalidCredential)
	if introspectionCalls.Load() != 2 {
		t.Fatal("positive introspection did not precede targeted revocation")
	}
	revocation.revoked.Store(false)
	initialJWKS := jwksCalls.Load()
	if initialJWKS != 1 {
		t.Fatalf("expected a cached key set in the first generation, got %d fetches", initialJWKS)
	}

	for round, lane := range []string{"exchange", "revocation"} {
		waiter := &portalTLSBarrier{entered: make(chan struct{}), release: make(chan struct{})}
		if lane == "exchange" {
			exchangeBlock.Store(waiter)
		} else {
			revocation.barrier.Store(waiter)
		}
		result := make(chan error, 1)
		go func() {
			grant, err := exchange()
			if grant != (cliportal.AccessGrant{}) {
				t.Error("late reply released an OAuth grant")
			}
			result <- err
		}()
		var entered bool
		select {
		case <-waiter.entered:
			entered = true
			projection.publish(next, round*2+2, false)
		case <-time.After(4 * time.Second):
		}
		close(waiter.release)
		exchangeBlock.Store(nil)
		revocation.barrier.Store(nil)
		if err := <-result; !entered || !errors.Is(err, cliportal.ErrKanameUnavailable) {
			t.Fatalf("old %s response was not rejected after rotation: entered=%t, error=%v", lane, entered, err)
		}
		if round == 0 {
			projection.publish(first, 3, false)
			checkGrant(520)
		}
	}

	before := exchangeCalls.Load()
	checkDenied(cliportal.ErrKanameUnavailable)
	if exchangeCalls.Load() != before {
		t.Fatal("OAuth secret reached the old CA")
	}
	install(next, 511, "spiffe://kaname.local/ns/prt-kaname/sa/other")
	checkDenied(cliportal.ErrKanameUnavailable)
	if exchangeCalls.Load() != before {
		t.Fatal("OAuth secret reached an unexpected SPIFFE identity")
	}
	install(next, 512, kindKanameServerURI)
	wrongDNS := testServiceIdentity(t, next.directory, next.ca, next.key, "wrong-address", kindKanameServerURI,
		x509.ExtKeyUsageServerAuth, 513, nil, "wrong.test")
	wrongPrivate, err := wrongDNS.Load()
	if err != nil {
		t.Fatal(err)
	}
	privateTLS.Store(wrongPrivate)
	checkDenied(cliportal.ErrKanameUnavailable)
	if jwksCalls.Load() != initialJWKS+1 {
		t.Fatal("an endpoint with the wrong hostname supplied a JWKS")
	}
	// The failed JWKS attempt has a retry backoff. Publishing a new client
	// identity generation allows an immediate retry with its own cache.
	projection.publish(first, 5, false)
	checkDenied(cliportal.ErrKanameUnavailable)
	projection.publish(next, 6, false)
	install(next, 514, kindKanameServerURI)
	checkGrant(521)
	if jwksCalls.Load() != initialJWKS+2 {
		t.Fatalf("new trust did not refetch the JWKS: %d requests", jwksCalls.Load())
	}
	projection.publish(next, 7, true)
	checkDenied(cliportal.ErrKanameUnavailable)
	projection.publish(next, 8, false)
	private := privateTLS.Load()
	withoutClientAuthentication := private.Clone()
	withoutClientAuthentication.ClientAuth = tls.NoClientCert
	privateTLS.Store(withoutClientAuthentication)
	beforeIntrospection := introspectionCalls.Load()
	checkDenied(cliportal.ErrKanameUnavailable)
	if introspectionCalls.Load() != beforeIntrospection {
		t.Fatal("introspection reached a peer that did not request the client pair")
	}
	privateTLS.Store(private)
	checkGrant(521)
}

type portalTLSReplies struct {
	bearer         string
	jwks, exchange []byte
}

type portalTLSBarrier struct {
	entered chan struct{}
	release chan struct{}
}

func (b *portalTLSBarrier) wait(ctx context.Context) {
	if b == nil {
		return
	}
	close(b.entered)
	select {
	case <-b.release:
	case <-ctx.Done():
	}
}

type portalTLSRevocation struct {
	iamv1.UnimplementedInternalSessionRevocationsServiceServer
	jti     string
	revoked atomic.Bool
	serial  atomic.Int64
	barrier atomic.Pointer[portalTLSBarrier]
}

func (f *portalTLSRevocation) IsRevoked(ctx context.Context, request *iamv1.IsRevokedRequest) (*iamv1.IsRevokedResponse, error) {
	f.barrier.Load().wait(ctx)
	return &iamv1.IsRevokedResponse{Revoked: request.GetTokenJti() != f.jti || f.revoked.Load()}, nil
}

func portalTLSPeer(t *testing.T, material *atomic.Pointer[tls.Config], handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return material.Load(), nil }}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func portalTLSJWT(t *testing.T, key *ecdsa.PrivateKey, issuer, audience, client, jti string) (string, []byte) {
	t.Helper()
	enc := base64.RawURLEncoding
	now := time.Now().Unix()
	claims, err := json.Marshal(map[string]any{
		"iss": issuer, "aud": audience, "sub": "fixture-user", "jti": jti, "iat": now - 5, "nbf": now - 5, "exp": now + 300,
		"kaname_principal_type": "user", "kaname_principal_id": "fixture-user", "kaname_active_account": "fixture-account",
		"client_id": client, "acr": "3", "auth_time": now - 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	message := enc.EncodeToString([]byte(`{"typ":"at+jwt","alg":"ES256","kid":"fixture"}`)) + "." + enc.EncodeToString(claims)
	digest := sha256.Sum256([]byte(message))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	var signature [64]byte
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	x, y := key.X.FillBytes(make([]byte, 32)), key.Y.FillBytes(make([]byte, 32))
	jwks, err := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kid": "fixture", "kty": "EC", "alg": "ES256", "use": "sig", "crv": "P-256",
		"x": enc.EncodeToString(x), "y": enc.EncodeToString(y),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return message + "." + enc.EncodeToString(signature[:]), jwks
}

func TestPortalTLSUsesConfiguredOAuthPeer(t *testing.T) {
	var calls atomic.Int64
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if len(r.TLS.PeerCertificates) != 0 || r.URL.Path != "/iam/v1/token" {
			t.Error("unexpected OAuth Gateway request")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
	}))
	defer gateway.Close()
	certificate := gateway.Certificate()
	if len(certificate.URIs) != 0 {
		t.Fatal("Gateway fixture has a URI identity")
	}
	ca := writeFile(t, protectedFixtureDir(t), "gateway.pem",
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}), 0644)
	pki := createKanamePKI(t, 530)
	profile := PortalKaname{
		Origin: gateway.URL, Issuer: gateway.URL, Audience: "https://iori.test", OAuthCAFile: ca,
		IntrospectionURL: gateway.URL + "/internal/tokens/introspect", IAMAddress: gateway.Listener.Addr().String(),
		InspectionTLS: pki.identity, UseIssuerJWKS: true, Timeout: Duration(time.Second),
	}
	client := portalOAuthClient{id: "oic-fixture", secret: []byte("client-secret-fixture")}
	for _, test := range []struct {
		name  string
		peer  portalOAuthPeer
		ca    string
		want  error
		calls int64
	}{
		{"autonomous Gateway", portalOAuthGateway, ca, cliportal.ErrInvalidCredential, 1},
		{"direct Kaname", portalOAuthKaname, ca, cliportal.ErrKanameUnavailable, 0},
		{"Gateway with foreign CA", portalOAuthGateway, pki.ca, cliportal.ErrKanameUnavailable, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			profile.OAuthCAFile = test.ca
			trust := portalTLSProfile{oauthPeer: test.peer}
			backend, err := profile.openClient("https://login.test"+cliportal.KanameOAuthCallbackPath, client, trust)
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			before := calls.Load()
			_, err = backend.Exchange(t.Context(), "code", fixturePortalVerifier, "2")
			if !errors.Is(err, test.want) || calls.Load()-before != test.calls {
				t.Fatalf("OAuth Gateway calls=%d, error=%v", calls.Load()-before, err)
			}
			material, err := profile.tlsMaterial(trust)()
			if err != nil {
				t.Fatal(err)
			}
			if err := material.Admission.Primary.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate}}); err == nil {
				t.Fatal("the private lane accepted the Gateway's DNS-only identity")
			}
		})
	}
}

func TestPortalGatewayWithStaleSystemBundleHonorsCutoff(t *testing.T) {
	old, next := createKanamePKI(t, 571), createKanamePKI(t, 572)
	now := time.Now().UTC()
	cutoff := now.Add(time.Minute)
	bundle := kanameTLSRotation(t, old, next, now.Add(-time.Minute), cutoff)
	client := next.identity
	client.CAFile = bundle
	profile := PortalKaname{OAuthCAFile: bundle, InspectionTLS: client}
	material, err := profile.tlsMaterial(portalTLSProfile{oauthPeer: portalOAuthGateway})()
	if err != nil {
		t.Fatal(err)
	}
	for i, pki := range []kanameTestPKI{old, next} {
		files := effectTestCertificate(t, pki.directory, pki.ca, pki.key, "envoy",
			"spiffe://iori.local/ns/prt-envoy/sa/gateway", x509.ExtKeyUsageServerAuth, 573+int64(i), "login.example.org")
		peer, err := files.Load()
		if err != nil {
			t.Fatal(err)
		}
		leaf := peer.Certificates[0].Leaf
		chains, err := leaf.Verify(x509.VerifyOptions{DNSName: "login.example.org", Roots: material.OAuth.RootCAs, CurrentTime: now})
		if err != nil {
			t.Fatal(err)
		}
		state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: chains}
		before := material.OAuthPeerDeadline(state, now)
		after := material.OAuthPeerDeadline(state, cutoff)
		if i == 0 && (!before.Equal(cutoff) || !after.IsZero()) {
			t.Fatal("a public gateway certificate issued by the retiring CA outlived its cutoff")
		}
		if i == 1 && (!before.After(cutoff) || !after.Equal(before)) {
			t.Fatal("the replacement gateway certificate inherited the retired CA deadline")
		}
	}
}

func TestPortalSystemClientCutoffInterruptsRevocation(t *testing.T) {
	old, next := createKanamePKI(t, 540), createKanamePKI(t, 550)
	var replies atomic.Pointer[portalTLSReplies]
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(replies.Load().exchange)
	}))
	defer gateway.Close()
	externalCA := writeFile(t, protectedFixtureDir(t), "gateway.pem",
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: gateway.Certificate().Raw}), 0644)
	const audience, clientID, jti = "https://iori.test", "oic-fixture", "session-fixture"
	signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bearer, jwks := portalTLSJWT(t, signingKey, gateway.URL, audience, clientID, jti)
	exchange, err := json.Marshal(map[string]any{"access_token": bearer, "token_type": "Bearer", "expires_in": 300})
	if err != nil {
		t.Fatal(err)
	}
	replies.Store(&portalTLSReplies{exchange: exchange, jwks: jwks, bearer: bearer})

	var privateTLS atomic.Pointer[tls.Config]
	revocation := &portalTLSRevocation{jti: jti}
	rpc := grpc.NewServer()
	iamv1.RegisterInternalSessionRevocationsServiceServer(rpc, revocation)
	defer rpc.Stop()
	private := portalTLSPeer(t, &privateTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/.well-known/kaname/jwks.json":
			w.Header().Set("Content-Type", "application/jwk-set+json")
			_, _ = w.Write(replies.Load().jwks)
		case len(r.TLS.PeerCertificates) != 1:
			t.Error("private call without its client certificate")
			w.WriteHeader(http.StatusForbidden)
		case strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc"):
			revocation.serial.Store(r.TLS.PeerCertificates[0].SerialNumber.Int64())
			rpc.ServeHTTP(w, r)
		default:
			if r.TLS.PeerCertificates[0].SerialNumber.Int64() != 550 || r.FormValue("token") != bearer {
				t.Error("introspection did not use the replacement client and exact bearer")
			}
			_, _ = io.WriteString(w, `{"active":true}`)
		}
	}))
	tlsConfig := next.server(t, 551, kindKanameServerURI)
	tlsConfig.ClientAuth = tls.VerifyClientCertIfGiven
	start := time.Now().UTC()
	cutoff := start.Add(2 * time.Second)
	overlap := kanameTLSRotation(t, old, next, start.Add(-time.Minute), cutoff)
	tlsConfig.ClientCAs, err = LoadRoots(overlap)
	if err != nil {
		t.Fatal(err)
	}
	privateTLS.Store(tlsConfig)

	// The server is already on its next key. The dedicated revocation
	// client is the only credential still signed by the retiring issuer.
	old.ca, next.ca, next.identity.CAFile = overlap, overlap, overlap
	projection := kanameTLSProjection(t)
	projection.publish(old, 1, false)
	profile := PortalKaname{
		Origin: gateway.URL, Issuer: gateway.URL, Audience: audience, OAuthCAFile: externalCA, UseIssuerJWKS: true,
		IntrospectionURL: private.URL + "/internal/tokens/introspect", IAMAddress: private.Listener.Addr().String(),
		InspectionTLS: next.identity, Timeout: Duration(10 * time.Second),
		SessionRevocation: &KanameSessionRevocation{Address: private.Listener.Addr().String(), TLS: projection.files},
	}
	trust := portalTLSProfile{oauthPeer: portalOAuthGateway}
	material, err := profile.tlsMaterial(trust)()
	if err != nil || !material.Admission.Deadline.Equal(cutoff) {
		t.Fatalf("dedicated client cutoff=%v, error=%v", material.Admission.Deadline, err)
	}
	backend, err := profile.openClient("https://login.test"+cliportal.KanameOAuthCallbackPath,
		portalOAuthClient{id: clientID, secret: []byte("client-secret-fixture")}, trust)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })

	hold := &portalTLSBarrier{entered: make(chan struct{}), release: make(chan struct{})}
	revocation.barrier.Store(hold)
	defer close(hold.release)
	result := make(chan error, 1)
	go func() {
		grant, err := backend.Exchange(t.Context(), "code", fixturePortalVerifier, "2")
		if grant != (cliportal.AccessGrant{}) {
			t.Error("pending revocation returned a grant after its client cutoff")
		}
		result <- err
	}()
	select {
	case <-hold.entered:
		if revocation.serial.Load() != 540 {
			t.Fatal("revocation did not use the retiring client")
		}
	case err := <-result:
		t.Fatalf("revocation failed before the cutoff: %v", err)
	case <-time.After(time.Until(cutoff)):
		t.Fatal("revocation did not start before the cutoff")
	}
	select {
	case err := <-result:
		if !errors.Is(err, cliportal.ErrKanameUnavailable) || time.Now().Before(cutoff) {
			t.Fatalf("pending revocation did not fail closed at the cutoff: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pending revocation remained open after the client cutoff")
	}
	revocation.barrier.Store(nil)
	if _, err := backend.Exchange(t.Context(), "code", fixturePortalVerifier, "2"); !errors.Is(err, cliportal.ErrKanameUnavailable) {
		t.Fatalf("stale revocation projection was accepted: %v", err)
	}
	projection.publish(next, 2, false)
	grant, err := backend.Exchange(t.Context(), "code", fixturePortalVerifier, "2")
	if err != nil || grant.AccessToken != bearer || revocation.serial.Load() != 550 {
		t.Fatalf("replacement revocation client failed: %v (serial %d)", err, revocation.serial.Load())
	}
}
