// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package access

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc"
)

const (
	browserClient = "oic-0123456789abcdefg"
	otherClient   = "oic-1123456789abcdefg"
)

func TestKanameBrowserReadRequiresPinnedDirectUser(t *testing.T) {
	authority := openTestAuthority(t, browserAuthorityConfig(t))
	browser := WithBrowserRead(t.Context(), browserClient)
	for _, test := range []struct {
		name   string
		ctx    context.Context
		change func(map[string]any)
	}{
		{"public admission", t.Context(), nil},
		{"unconfigured client in scope", WithBrowserRead(t.Context(), otherClient), func(c map[string]any) { c["client_id"] = otherClient }},
		{"blank client in scope", WithBrowserRead(t.Context(), ""), nil},
		{"pinned CLI token in browser scope", browser, func(c map[string]any) { c["client_id"] = "portal" }},
		{"insufficient browser assurance", browser, func(c map[string]any) { c["acr"] = "1" }},
		{"wrong audience", browser, func(c map[string]any) { c["aud"] = "https://different.iori.test" }},
		{"mixed audience", browser, func(c map[string]any) { c["aud"] = []string{testAudience, "https://different.iori.test"} }},
		{"duplicate audience", browser, func(c map[string]any) { c["aud"] = []string{testAudience, testAudience} }},
		{"empty audience", browser, func(c map[string]any) { c["aud"] = "" }},
		{"absent audience", browser, func(c map[string]any) { delete(c, "aud") }},
		{"delegated", browser, func(c map[string]any) { c["act"] = map[string]string{"sub": "delegate"} }},
		{"null delegation", browser, func(c map[string]any) { c["act"] = nil }},
		{"missing authentication level", browser, func(c map[string]any) { delete(c, "acr") }},
		{"missing authentication time", browser, func(c map[string]any) { delete(c, "auth_time") }},
		{"sender constrained", browser, func(c map[string]any) { c["cnf"] = map[string]string{"jkt": "other-key"} }},
		{"service account has its regular key and browser client ID", browser, func(c map[string]any) {
			for k, v := range serviceAccountClaims() {
				c[k] = v
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			claims := testClaims()
			claims["client_id"] = browserClient
			if test.change != nil {
				test.change(claims)
			}
			peer := attachBrowserPeer(t, authority, testJWT(t, claims))
			if _, err := authority.Authenticate(test.ctx, peer.bearer); !errors.Is(err, ErrUnauthenticated) ||
				peer.introspections != 0 || peer.revocations != 0 {
				t.Fatalf("invalid browser credential reached Kaname: %v", err)
			}
		})
	}

	cli := attachBrowserPeer(t, authority, testJWT(t, testClaims()))
	if actor, err := authority.Authenticate(t.Context(), cli.bearer); err != nil || actor.ClientID != "portal" || cli.revocations != 1 {
		t.Fatalf("normal CLI admission = %v, %v", actor.ClientID, err)
	}

	config := browserAuthorityConfig(t)
	config.BrowserReadClientID = ""
	unpinned := openTestAuthority(t, config)
	claims := testClaims()
	claims["client_id"] = browserClient
	peer := attachBrowserPeer(t, unpinned, testJWT(t, claims))
	if _, err := unpinned.Authenticate(browser, peer.bearer); !errors.Is(err, ErrUnauthenticated) || peer.introspections != 0 {
		t.Fatalf("browser client accepted by unpinned authority: %v", err)
	}
}

func TestKanameBrowserReadScopeSurvivesDerivedContexts(t *testing.T) {
	cfg := browserAuthorityConfig(t)
	cfg.VaultExchange = testVaultExchange(func(context.Context, []byte, VaultExchangeRequest) (VaultExchangeResponse, error) {
		t.Fatal("browser bearer reached Vault exchange")
		return VaultExchangeResponse{}, nil
	})
	authority := openTestAuthority(t, cfg)
	claims := testClaims()
	claims["client_id"], claims["aud"] = browserClient, testAudience
	peer := attachBrowserPeer(t, authority, testJWT(t, claims))

	request, finishRequest := context.WithCancel(WithBrowserRead(t.Context(), browserClient))
	defer finishRequest()
	admission, cancel := context.WithTimeout(WithTraceID(request, "request-123"), time.Second)
	defer cancel()
	actor, err := authority.Authenticate(admission, peer.bearer)
	if err != nil || actor.ClientID != browserClient || actor.DirectAudience != testAudience || actor.SubjectID != "user:usr1" {
		t.Fatalf("browser admission = %v, %v", actor.SubjectID, err)
	}
	service, finishService := context.WithDeadline(admission, actor.ExpiresAt)
	defer finishService()
	if allowed, err := authority.Check(service, actor, "iori_environment:env1", "v_readenvironment"); err != nil || !allowed {
		t.Fatalf("read permission = %v, %v", allowed, err)
	}
	if err := authority.Revalidate(service, actor); err != nil {
		t.Fatalf("read credential revalidation = %v", err)
	}
	for _, ctx := range []context.Context{t.Context(), WithBrowserRead(t.Context(), browserClient), WithBrowserRead(service, otherClient)} {
		if allowed, err := authority.Check(ctx, actor, "iori_environment:env1", "v_readenvironment"); allowed || !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("read with a different admission = %v, %v", allowed, err)
		}
		if err := authority.Revalidate(ctx, actor); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("revalidation with a different admission = %v", err)
		}
	}

	other := openTestAuthority(t, cfg)
	if err := other.Revalidate(service, actor); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("browser actor accepted by different authority: %v", err)
	}
	for _, question := range [][2]string{
		{"iori_environment:env1", "v_writespec"},
		{"iori_application:app1", "v_confirmapplicationregistration"},
		{"iori_secret:secret1", "v_readsecretvalue"},
		{"iori_config:config1", "v_readconfigvalues"},
		{"project:project1", "admin"},
	} {
		if allowed, err := authority.Check(service, actor, question[0], question[1]); allowed || !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("browser question %v = %v, %v", question, allowed, err)
		}
	}
	if allowed, err := authority.CheckProjectEditor(service, actor, actor.SubjectID, "project1"); allowed || !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("browser actor reused for the stored initiator = %v, %v", allowed, err)
	}
	if _, err := authority.ImageImportTokenID(service, actor); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("browser actor reused for a queued publication = %v", err)
	}
	if digest, err := authority.CredentialDigest(service, actor); !errors.Is(err, ErrUnauthenticated) || digest != ([32]byte{}) {
		t.Errorf("browser actor used as proof of possession = %v", err)
	}
	if _, err := authority.ExchangeVaultGrant(service, actor, [32]byte{}, VaultExchangeRequest{}, func(context.Context) error {
		t.Fatal("browser bearer reached Vault preflight")
		return nil
	}); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("browser actor reused for Vault exchange = %v", err)
	}
	controller := actor
	controller.InstallationController = true
	if err := authority.Revalidate(service, controller); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("browser actor accepted with controller flag: %v", err)
	}
	if peer.introspections != 3 || peer.revocations != 3 || peer.checks != 1 {
		t.Fatalf("unexpected peer calls: %d introspections, %d revocations, %d permissions", peer.introspections, peer.revocations, peer.checks)
	}

	peer.revoked = true
	if err := authority.Revalidate(service, actor); !errors.Is(err, ErrUnauthenticated) || peer.revocations != 4 {
		t.Errorf("revoked browser actor = %v", err)
	}
	finishRequest()
	if err := authority.Revalidate(context.WithoutCancel(service), actor); !errors.Is(err, ErrUnavailable) || peer.revocations != 4 {
		t.Errorf("browser actor reused after the request ended = %v", err)
	}
}

func TestKanameBrowserReadPinConfiguration(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*KanameConfig)
	}{
		{"uppercase client", func(c *KanameConfig) { c.BrowserReadClientID = strings.ToUpper(browserClient) }},
		{"short client", func(c *KanameConfig) { c.BrowserReadClientID = browserClient[:len(browserClient)-1] }},
		{"invalid client alphabet", func(c *KanameConfig) { c.BrowserReadClientID = "oic-o123456789abcdefg" }},
		{"reused primary client", func(c *KanameConfig) { c.PortalClientID = c.BrowserReadClientID }},
		{"service account authority", func(c *KanameConfig) { c.PortalClientID = "" }},
		{"direct audience authority", func(c *KanameConfig) { c.RequireDirectAudience = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := browserAuthorityConfig(t)
			test.change(&cfg)
			if authority, err := NewKaname(cfg); err == nil {
				_ = authority.Close()
				t.Fatal("invalid browser admission profile was accepted")
			}
		})
	}
	if direct, err := NewDirectKaname(browserAuthorityConfig(t)); err == nil {
		_ = direct.Close()
		t.Fatal("credential relay accepted the browser client pin")
	}
}

func TestKanameBrowserReadPinAndAttemptSurviveTLSRotation(t *testing.T) {
	cfg := browserAuthorityConfig(t)
	material := KanameTLSMaterial{Primary: cfg.TLSConfig, Deadline: time.Now().Add(time.Minute)}
	cfg.ReadTLS = func() (KanameTLSMaterial, error) { return material, nil }
	authority := openTestAuthority(t, cfg)
	claims := testClaims()
	claims["client_id"] = browserClient
	bearer := testJWT(t, claims)
	firstPeer := attachBrowserPeer(t, authority.rotation.current.client, bearer)
	first := WithBrowserRead(t.Context(), browserClient)
	actor, err := authority.Authenticate(first, bearer)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.Revalidate(first, actor); err != nil {
		t.Fatalf("current generation revalidation: %v", err)
	}

	material.Primary = browserAuthorityConfig(t).TLSConfig
	if err := authority.Revalidate(first, actor); !errors.Is(err, ErrUnavailable) || firstPeer.introspections != 2 {
		t.Fatalf("retired generation was reused: %v", err)
	}
	secondPeer := attachBrowserPeer(t, authority.rotation.current.client, bearer)
	second := WithBrowserRead(t.Context(), browserClient)
	nextActor, err := authority.Authenticate(second, bearer)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.Revalidate(first, nextActor); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("new generation lost the attempt binding: %v", err)
	}
	if err := authority.Revalidate(second, nextActor); err != nil || secondPeer.introspections != 2 {
		t.Fatalf("new generation lost browser admission: %v", err)
	}
}

func browserAuthorityConfig(t *testing.T) KanameConfig {
	t.Helper()
	certificate, root := testCertificate(t)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return KanameConfig{
		IntrospectionURL: "https://kaname.test" + introspectionPath,
		IAMAddress:       "kaname.test:443",
		Issuer:           testIssuer, Audience: testAudience, PortalClientID: "portal", BrowserReadClientID: browserClient,
		ServiceAccountClients: map[string]string{"sack1": "sva1"},
		Timeout:               time.Second,
		TLSConfig:             &tls.Config{Certificates: []tls.Certificate{certificate}, RootCAs: roots},
	}
}

type browserReadPeer struct {
	iamv1.InternalIAMServiceClient
	iamv1.InternalSessionRevocationsServiceClient
	t                                   *testing.T
	bearer                              string
	introspections, revocations, checks int
	revoked                             bool
}

func attachBrowserPeer(t *testing.T, authority *Kaname, bearer string) *browserReadPeer {
	t.Helper()
	peer := &browserReadPeer{t: t, bearer: bearer}
	authority.introspection.Transport = peer
	authority.iam, authority.revocations = peer, peer
	return peer
}

func (p *browserReadPeer) RoundTrip(r *http.Request) (*http.Response, error) {
	defer r.Body.Close()
	p.introspections++
	if err := r.ParseForm(); err != nil || r.Method != http.MethodPost ||
		r.URL.Path != introspectionPath || r.PostFormValue("token") != p.bearer {
		p.t.Fatal("introspection used a different request or token")
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"active":true}`))}, nil
}

func (p *browserReadPeer) IsRevoked(_ context.Context, request *iamv1.IsRevokedRequest, _ ...grpc.CallOption) (*iamv1.IsRevokedResponse, error) {
	p.revocations++
	if request.GetTokenJti() != "tok1" {
		p.t.Fatal("revocation check used a different JTI")
	}
	return &iamv1.IsRevokedResponse{Revoked: p.revoked}, nil
}

func (p *browserReadPeer) Check(_ context.Context, request *iamv1.CheckRequest, _ ...grpc.CallOption) (*iamv1.CheckResponse, error) {
	p.checks++
	if request.GetSubjectId() != "user:usr1" || request.GetObject() != "iori_environment:env1" ||
		request.GetRelation() != "v_readenvironment" || request.GetTraceId() != "request-123" {
		p.t.Fatal("permission check used a different read question")
	}
	return &iamv1.CheckResponse{Allowed: true}, nil
}
