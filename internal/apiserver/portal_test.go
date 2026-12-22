// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/cliportal/portalroute"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	portalTestOrigin = "https://embedded-iori.invalid"
	portalTestEnv    = "ien-00000000000000001"
	portalTestBearer = "portal-recipient-token"
)

func TestEmbeddedPortalReadsRevisionThroughPublicAPI(t *testing.T) {
	fixture := newPortalTestFixture(t)
	svc, err := fixture.service(t, service.SpecRules{CurrentVersion: spec.Version1, Normalize: spec.NormalizeDL01}).WithRevisionStatusReads(fixture)
	if err != nil {
		t.Fatal(err)
	}
	server := newEmbeddedPortalTestServer(t, fixture, svc)
	browser := &portalTestBrowser{handler: server.public.Handler}
	const page = "/environments/" + portalTestEnv + "/revisions/7"
	browser.request(t, http.MethodGet, page, "", http.StatusServiceUnavailable)
	server.probes.accepting.Store(true)
	browser.signIn(t, page)
	browser.request(t, http.MethodGet, page+"/status", "", http.StatusUnauthorized)
	proof := browser.view(t, page)

	for _, tc := range []struct {
		name                           string
		permitted, visible, revoke     bool
		authError                      error
		status, authentications, reads int
	}{
		{name: "allowed", permitted: true, status: http.StatusOK, authentications: 2, reads: 1},
		{name: "hidden environment", status: http.StatusNotFound, authentications: 1},
		{name: "visible without status permission", visible: true, status: http.StatusForbidden, authentications: 2},
		{name: "permission revoked after Gateway admission", permitted: true, visible: true, revoke: true,
			status: http.StatusForbidden, authentications: 2},
		{name: "Kaname unavailable", authError: access.ErrUnavailable, status: http.StatusServiceUnavailable, authentications: 1},
		{name: "revoked session", authError: access.ErrUnauthenticated, status: http.StatusUnauthorized, authentications: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture.permitted, fixture.visible, fixture.revoke, fixture.authError = tc.permitted, tc.visible, tc.revoke, tc.authError
			fixture.authentications, fixture.reads = 0, 0
			fixture.traces = nil
			reply := browser.request(t, http.MethodGet, page+"/status", proof, tc.status)
			if fixture.authentications != tc.authentications || fixture.reads != tc.reads {
				t.Fatalf("authenticated %d times and read %d revisions, want %d and %d",
					fixture.authentications, fixture.reads, tc.authentications, tc.reads)
			}
			if len(fixture.traces) == 2 && fixture.traces[0] == fixture.traces[1] {
				t.Error("Gateway and API authentication did not use independent attempts")
			}
			if strings.Contains(reply.Body.String(), portalTestBearer) || reply.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("unsafe browser response")
			}
			if tc.status == http.StatusOK {
				var view struct{ State, Revision string }
				if err := json.Unmarshal(reply.Body.Bytes(), &view); err != nil || view.State != "unassigned" || view.Revision != "7" {
					t.Fatalf("invalid revision projection: %+v, %v", view, err)
				}
			}
		})
	}
}

func newPortalTestFixture(t *testing.T) *portalTestFixture {
	t.Helper()
	return &portalTestFixture{
		t: t, address: store.Address{AccountID: "account", ProjectID: "project",
			ApplicationID: "iap-00000000000000001", EnvironmentID: portalTestEnv},
		identity: cliportal.Identity{
			SubjectID: "user:recipient", ClientID: "portal", AccountID: "account",
			Audience: "iori", ACR: "1", ExpiresAt: time.Now().UTC().Add(time.Minute),
		},
	}
}

func (f *portalTestFixture) service(t *testing.T, rules service.SpecRules) *service.Service {
	t.Helper()
	keys, err := service.NewPreconditionKeys("v1", map[string][]byte{"v1": bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	base, err := service.New(f, f, f, f, keys, rules)
	if err != nil {
		t.Fatal(err)
	}
	return base
}

func newEmbeddedPortalTestServer(t *testing.T, fixture *portalTestFixture, svc *service.Service) *Server {
	t.Helper()
	sessions, err := cliportal.NewSessionStore(cliportal.SessionConfig{
		PortalOrigin: portalTestOrigin, APIOrigins: []string{portalTestOrigin}, AllowedACRs: []string{"1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	primary, err := cliportal.NewEmbeddedHandler(portalTestOrigin, sessions, fixture)
	if err != nil {
		t.Fatal(err)
	}
	login, err := cliportal.NewPublicLogin(primary)
	if err != nil {
		t.Fatal(err)
	}

	serverCertificate := testCert(t, x509.ExtKeyUsageServerAuth)
	roots := x509.NewCertPool()
	roots.AddCert(testCert(t, x509.ExtKeyUsageClientAuth).Leaf)
	server, err := New(Config{
		PublicAddress: "127.0.0.1:11443", PrivateAddress: "127.0.0.1:11444", OpsAddress: "127.0.0.1:11445",
		PublicCertificate: serverCertificate, PrivateCertificate: serverCertificate, ControllerRoots: roots,
		ShutdownTimeout: time.Second, PublicLogin: login,
	}, Dependencies{
		Service: svc, PublicAuthority: fixture, PrivateAuthority: fixture, ControllerVerifier: verifiedController{},
		EmptyControllerCatalog: true, CheckReadiness: func(context.Context) (error, error) { return nil, nil },
		Metrics: http.NotFoundHandler(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.private.Stop)
	return server
}

type portalTestBrowser struct {
	handler http.Handler
	cookie  *http.Cookie
}

func (b *portalTestBrowser) request(t *testing.T, method, path, proof string, want int) *httptest.ResponseRecorder {
	t.Helper()
	// Run only the assembled handler. The reserved origin has no API listener.
	r := httptest.NewRequestWithContext(t.Context(), method, portalTestOrigin+path, nil)
	r.Header.Set("Origin", portalTestOrigin)
	if b.cookie != nil {
		r.AddCookie(b.cookie)
	}
	if proof != "" {
		r.Header.Set(portalroute.ViewHeader, proof)
		r.Header.Set("Authorization", "Bearer spoofed-browser-token")
		r.Header.Set("Prefer", "return=minimal")
	}
	w := httptest.NewRecorder()
	b.handler.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("%s %s: %d, want %d: %s", method, path, w.Code, want, w.Body)
	}
	return w
}

func (b *portalTestBrowser) signIn(t *testing.T, page string) {
	t.Helper()
	pageCookies := b.request(t, http.MethodGet, page, "", http.StatusOK).Result().Cookies()
	if len(pageCookies) != 1 {
		t.Fatalf("browser page set %d cookies", len(pageCookies))
	}
	b.cookie = pageCookies[0]
	start := b.request(t, http.MethodPost, page, "", http.StatusOK)
	var authorization struct{ AuthorizationURL string }
	if err := json.Unmarshal(start.Body.Bytes(), &authorization); err != nil {
		t.Fatal(err)
	}
	location, err := url.Parse(authorization.AuthorizationURL)
	if err != nil || location.Host != "kaname.invalid" || location.Query().Get("state") == "" {
		t.Fatal("missing the configured OAuth state")
	}
	callback := cliportal.KanameOAuthCallbackPath + "?" + url.Values{
		"state": {location.Query().Get("state")}, "code": {"fixture-code"},
	}.Encode()
	if reply := b.request(t, http.MethodGet, callback, "", http.StatusSeeOther); reply.Header().Get("Location") != page {
		t.Fatal("OAuth callback returned to a different page")
	}
}

func (b *portalTestBrowser) view(t *testing.T, page string) string {
	t.Helper()
	viewPattern := regexp.MustCompile(`data-view="([A-Za-z0-9_-]{43})"`)
	match := viewPattern.FindStringSubmatch(b.request(t, http.MethodGet, page, "", http.StatusOK).Body.String())
	if len(match) != 2 {
		t.Fatal("missing the browser view proof")
	}
	return match[1]
}

type portalTestFixture struct {
	service.Repository
	service.ManifestChecker
	t                          *testing.T
	address                    store.Address
	identity                   cliportal.Identity
	authError                  error
	permitted, visible, revoke bool
	relation                   string
	authentications, reads     int
	traces                     []string
	snapshot                   *store.Snapshot
	assignment                 *store.AssignmentRecord
}

func (*portalTestFixture) BuildAuthorizationURL(state, challenge, _ string) (string, error) {
	return "https://kaname.invalid/authorize?" + url.Values{"state": {state}, "challenge": {challenge}}.Encode(), nil
}

func (f *portalTestFixture) Exchange(_ context.Context, code, verifier, acr string) (cliportal.AccessGrant, error) {
	if code != "fixture-code" || verifier == "" || acr != f.identity.ACR {
		return cliportal.AccessGrant{}, cliportal.ErrInvalidCredential
	}
	return cliportal.AccessGrant{AccessToken: portalTestBearer, Identity: f.identity}, nil
}

func (f *portalTestFixture) Verify(_ context.Context, bearer, acr string) (cliportal.Identity, error) {
	if bearer != portalTestBearer || acr != f.identity.ACR {
		return cliportal.Identity{}, cliportal.ErrInvalidCredential
	}
	return f.identity, nil
}

func (f *portalTestFixture) Authenticate(ctx context.Context, bearer string) (access.Actor, error) {
	f.authentications++
	trace := access.TraceIDFromContext(ctx)
	f.traces = append(f.traces, trace)
	if trace == "" || bearer != portalTestBearer {
		f.t.Error("authentication did not receive the browser session bearer in a bound attempt")
		return access.Actor{}, access.ErrUnauthenticated
	}
	return access.Actor{SubjectID: f.identity.SubjectID, ClientID: f.identity.ClientID,
		Level: 1, ExpiresAt: f.identity.ExpiresAt}, f.authError
}

func (f *portalTestFixture) Check(_ context.Context, actor access.Actor, object, relation string) (bool, error) {
	if actor.SubjectID != f.identity.SubjectID || actor.ClientID != f.identity.ClientID || object != "iori_environment:"+portalTestEnv {
		f.t.Error("IAM check used a different principal or scope")
		return false, access.ErrUnavailable
	}
	if relation == "v_readenvironment" {
		return f.visible, nil
	}
	if relation == f.relation || relation == "v_readrevisionstatus" && f.relation == "" {
		return f.permitted && !(f.revoke && f.authentications > 1), nil
	}
	f.t.Errorf("unexpected IAM relation %s", relation)
	return false, access.ErrUnavailable
}

func (f *portalTestFixture) GetEnvironment(_ context.Context, id string) (store.Environment, error) {
	return store.Environment{Address: f.address, Confirmed: id == f.address.EnvironmentID}, nil
}

func (f *portalTestFixture) Confirmed(_ context.Context, address store.Address) (bool, error) {
	return address == f.address, nil
}

func (f *portalTestFixture) ReadRevisionStatus(_ context.Context, address store.Address, revision int64, _ time.Time) (store.RevisionStatusState, error) {
	f.reads++
	if address == f.address && revision == 0 && f.snapshot != nil {
		return store.RevisionStatusState{Assignment: store.AssignmentState{Address: address, Current: f.snapshot}, Target: f.snapshot}, nil
	}
	if address != f.address || revision != 7 {
		f.t.Error("API read a different environment or revision")
		return store.RevisionStatusState{}, store.ErrNotFound
	}
	target := &store.Snapshot{Revision: revision}
	return store.RevisionStatusState{Assignment: store.AssignmentState{Address: address, Current: target}, Target: target}, nil
}
