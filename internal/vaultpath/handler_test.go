// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	handlerPeer      = "spiffe://iori.test/clients/vault-api"
	handlerNamespace = "tenant/iori"
	handlerToken     = "fixture.oauth.access"
	handlerProof     = "fixture.operation.signature"
	handlerAttempt   = "2e5ba62c-af22-4870-bbfa-813df8e9967a"
	handlerPath      = "/v1/kv/iori/data/account/project/ien-0123456789abcdefg/secret/ise-0123456789abcdefg/1"
	handlerCAS       = `{"options":{"cas":0},"data":{"_iori_operation_AAAAAAAAAAAAAAAAAAAAAA":"1","key":"value"}}`
	handlerCASReply  = `{"data":{"version":1,"destroyed":false,"deletion_time":""}}`
)

type handlerTrust struct {
	t             *testing.T
	actor         access.Actor
	deadline      time.Time
	route         vaultkv.Route
	operation     vaultkv.Operation
	endpoint      vaultkv.Endpoint
	body          string
	checks        []vaultgrant.Authorization
	projection    vaultgrant.AppliedProjection
	seen          []string
	admissions    atomic.Int32
	dispatched    atomic.Int32
	denyIAM       bool
	authErr       error
	consumeErr    error
	badProjection bool
}

func (f *handlerTrust) Issuer() string             { return "https://kaname.example" }
func (f *handlerTrust) Audience() string           { return "https://vault.example" }
func (f *handlerTrust) Endpoint() vaultkv.Endpoint { return f.endpoint }

func (f *handlerTrust) Authenticate(_ context.Context, raw string) (access.Actor, error) {
	f.seen = append(f.seen, "authenticate")
	if raw != handlerToken {
		f.t.Error("changed authenticator input")
	}
	return f.actor, f.authErr
}

func (f *handlerTrust) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	f.seen = append(f.seen, relation)
	if ctx.Err() != nil || actor != f.actor || !slices.Contains(f.checks, vaultgrant.Authorization{Object: object, Relation: relation}) {
		f.t.Error("changed IAM authorization input")
	}
	return !f.denyIAM, nil
}

func (f *handlerTrust) WithOriginalCredential(ctx context.Context, actor access.Actor, digest [sha256.Size]byte,
	preflight func(context.Context) error, use func(context.Context, []byte) error) error {
	f.seen = append(f.seen, "fresh credential")
	if actor != f.actor || digest != sha256.Sum256([]byte(handlerToken)) {
		f.t.Error("changed credential binding")
		return access.ErrUnauthenticated
	}
	if err := preflight(ctx); err != nil {
		return err
	}
	return use(ctx, []byte(handlerToken))
}

func (f *handlerTrust) Verify(_ time.Time, raw string, token vaultgrant.ProtectedToken,
	observed vaultgrant.ProtectedProofRequest) (vaultgrant.VerifiedProtectedProof, error) {
	f.seen = append(f.seen, "proof")
	if raw != handlerProof || token.Actor != f.actor || token.Issuer != f.Issuer() || token.Audience != f.Audience() ||
		token.Digest != sha256.Sum256([]byte(handlerToken)) || observed.Route != f.route ||
		observed.Namespace != handlerNamespace || string(observed.Body) != f.body {
		f.t.Error("changed proof verification input")
		return vaultgrant.VerifiedProtectedProof{}, vaultgrant.ErrProtectedProof
	}
	return vaultgrant.VerifiedProtectedProof{
		Scope:      vaultgrant.Scope{AttemptID: handlerAttempt, Operation: f.operation, Authorizations: f.checks},
		Projection: f.projection, ExpiresAt: f.deadline,
	}, nil
}

func (f *handlerTrust) ReadApplied(ctx context.Context, scope vaultgrant.Scope, digest string) (vaultgrant.AppliedProjection, error) {
	f.seen = append(f.seen, "projection")
	wantDigest := sha256.Sum256([]byte(handlerProof))
	if ctx.Err() != nil || scope.AttemptID != handlerAttempt || !slices.Equal(scope.Authorizations, f.checks) ||
		digest != "sha256:"+hex.EncodeToString(wantDigest[:]) {
		f.t.Error("changed projection read input")
	}
	if f.badProjection {
		return vaultgrant.AppliedProjection{Revision: "changed", Digest: f.projection.Digest}, nil
	}
	return f.projection, nil
}

func (f *handlerTrust) Consume(ctx context.Context, attemptID string, expiresAt time.Time) (bool, error) {
	f.seen = append(f.seen, "consume")
	if ctx.Err() != nil || attemptID != handlerAttempt || !expiresAt.Equal(f.deadline) {
		f.t.Error("ledger did not receive the precise signed expiry and attempt")
	}
	if f.consumeErr != nil {
		return false, f.consumeErr
	}
	return f.admissions.CompareAndSwap(0, 1), nil
}

func newHandlerTest(t *testing.T, method string, status int, upstreamBody string) (*Handler, *handlerTrust) {
	t.Helper()
	return newHandlerTestWithOpenBao(t, method, status, upstreamBody, nil)
}

func newHandlerTestWithOpenBao(t *testing.T, method string, status int, upstreamBody string, inline *OpenBaoInline) (*Handler, *handlerTrust) {
	t.Helper()
	f := &handlerTrust{t: t, route: vaultkv.Route{Method: method, Path: handlerPath},
		actor: access.Actor{SubjectID: "user:original", ClientID: "vault-user", ExpiresAt: time.Now().Add(time.Minute)},
		checks: []vaultgrant.Authorization{
			{Object: "iori_config:resource", Relation: "v_readconfig"},
			{Object: "iori_config:resource", Relation: "v_readconfigvalues"},
		},
		projection: vaultgrant.AppliedProjection{Revision: "applied", Digest: "sha256:fixture"},
	}
	if method == http.MethodPost {
		f.body, f.operation = handlerCAS, vaultkv.OperationCASCreate
		f.checks = []vaultgrant.Authorization{{Object: "iori_secret:resource", Relation: "v_updatesecret"}}
	} else {
		f.route.RawQuery, f.operation = "version=1", vaultkv.OperationDataRead
	}
	wantAuth := make(http.Header)
	if inline == nil {
		wantAuth.Set("X-Vault-Token", handlerToken)
	} else {
		wantAuth.Set("X-Vault-Inline-Auth-Path", "auth/"+inline.AuthMount+"/login")
		wantAuth.Set("X-Vault-Inline-Auth-Parameter-JWT", base64.RawURLEncoding.EncodeToString([]byte(`{"key":"jwt","value":"`+handlerToken+`"}`)))
		wantAuth.Set("X-Vault-Inline-Auth-Parameter-Role", base64.RawURLEncoding.EncodeToString([]byte(`{"key":"role","value":"`+inline.Role+`"}`)))
	}
	vault := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.dispatched.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil || f.admissions.Load() != 1 || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 ||
			r.Method != f.route.Method || r.URL.Path != f.route.Path || r.URL.RawQuery != f.route.RawQuery ||
			r.Header.Get(NamespaceHeader) != f.endpoint.Namespace ||
			r.Header.Get(ProofHeader) != "" || r.Header.Get(TokenHeader) != "" || r.Header.Get("X-Vault-Wrap-TTL") != "" ||
			string(body) != f.body {
			t.Error("Vault received an altered or unconsumed operation")
		}
		for _, name := range []string{"X-Vault-Token", "X-Vault-Inline-Auth-Path", "X-Vault-Inline-Auth-Parameter-JWT",
			"X-Vault-Inline-Auth-Parameter-Role", "X-Vault-Inline-Auth-Operation", "X-Vault-Inline-Auth-Namespace",
			"X-Vault-Inline-Auth-Parameter-Untrusted"} {
			if !slices.Equal(r.Header.Values(name), wantAuth.Values(name)) {
				t.Errorf("upstream received unexpected authentication header %s", name)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if status == http.StatusTemporaryRedirect {
			w.Header().Set("Location", "/should-not-be-followed")
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, upstreamBody)
	}))
	vault.StartTLS()
	t.Cleanup(vault.Close)
	roots := x509.NewCertPool()
	roots.AddCert(vault.Certificate())
	f.endpoint = vaultkv.Endpoint{Origin: vault.URL, KVMount: "kv/iori", Namespace: handlerNamespace, AuthMode: vaultkv.AuthProtectedOAuth}
	handler, err := NewHandler(Config{
		Endpoint:  f.endpoint,
		CallerURI: handlerPeer, RootCAs: roots, Timeout: 2 * time.Second,
		OpenBao: inline,
	}, f, f, f, f)
	if err != nil {
		t.Fatal(err)
	}
	f.deadline = time.Now().Add(3 * time.Second)
	return handler, f
}

func TestProtectedHandlerRejectsDifferentVerifierEndpoint(t *testing.T) {
	handler, f := newHandlerTest(t, http.MethodPost, http.StatusOK, handlerCASReply)
	f.endpoint.Origin = "https://different-vault.example"
	if _, err := NewHandler(handler.config, f, f, f, f); err == nil {
		t.Fatal("handler accepted a verifier pinned to another Vault origin")
	}
}

func handlerClientTLS(t *testing.T) *tls.ConnectionState {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(handlerPeer)
	if err != nil {
		t.Fatal(err)
	}
	profile := &x509.Certificate{SerialNumber: big.NewInt(1),
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		URIs: []*url.URL{uri}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, profile, profile, public, private)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13,
		PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
}

func handlerRequest(t *testing.T, f *handlerTrust) *http.Request {
	t.Helper()
	uri := f.route.Path
	if f.route.RawQuery != "" {
		uri += "?" + f.route.RawQuery
	}
	req := httptest.NewRequestWithContext(t.Context(), f.route.Method, uri, strings.NewReader(f.body))
	req.TLS = handlerClientTLS(t)
	req.Header.Set(TokenHeader, "Bearer "+handlerToken)
	req.Header.Set(ProofHeader, handlerProof)
	req.Header.Set(NamespaceHeader, handlerNamespace)
	req.Header.Set("X-Vault-Wrap-TTL", "15s")
	if req.Method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}

func TestProtectedHandlerConsumesBeforeDispatch(t *testing.T) {
	handler, fixture := newHandlerTest(t, http.MethodPost, http.StatusOK, handlerCASReply)
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, handlerRequest(t, fixture))
	var reply Response
	if err := json.Unmarshal(res.Body.Bytes(), &reply); err != nil || res.Code != http.StatusOK ||
		reply.Version != WireVersion || reply.AttemptID != handlerAttempt || reply.StatusCode != http.StatusOK ||
		string(reply.Body) != handlerCASReply ||
		!slices.Equal(fixture.seen, []string{"authenticate", "proof", "fresh credential", "v_updatesecret", "projection", "consume"}) {
		t.Fatal("protected write did not return its precise observed, admitted Vault outcome")
	}

	again := httptest.NewRecorder()
	handler.ServeHTTP(again, handlerRequest(t, fixture))
	if again.Code != http.StatusConflict || fixture.dispatched.Load() != 1 || strings.Contains(again.Body.String(), handlerAttempt) {
		t.Fatalf("replay returned status %d with %d total Vault requests", again.Code, fixture.dispatched.Load())
	}
}

func TestProtectedHandlerUsesPinnedOpenBaoInlineAuth(t *testing.T) {
	inline := &OpenBaoInline{AuthMount: "kaname-jwt", Role: "iori-human"}
	handler, fixture := newHandlerTestWithOpenBao(t, http.MethodPost, http.StatusOK, handlerCASReply, inline)
	*inline = OpenBaoInline{AuthMount: "other", Role: "other-role"}
	request := handlerRequest(t, fixture)
	request.Header.Set("X-Vault-Inline-Auth-Path", "auth/other/login")
	request.Header.Set("X-Vault-Inline-Auth-Operation", "delete")
	request.Header.Set("X-Vault-Inline-Auth-Namespace", "foreign")
	request.Header.Set("X-Vault-Inline-Auth-Parameter-Untrusted", "untrusted")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var reply Response
	if err := json.Unmarshal(response.Body.Bytes(), &reply); err != nil || response.Code != http.StatusOK ||
		reply.AttemptID != handlerAttempt || reply.StatusCode != http.StatusOK || string(reply.Body) != handlerCASReply ||
		fixture.admissions.Load() != 1 || fixture.dispatched.Load() != 1 {
		t.Fatal("the protected OpenBao write did not return its observed KV result")
	}
}

func TestOpenBaoInlineRejectsNonLiteralMountAndRole(t *testing.T) {
	if !(OpenBaoInline{AuthMount: "Kaname_JWT", Role: strings.Repeat("r", 64)}).Valid() {
		t.Fatal("valid OpenBao inline profile rejected")
	}
	for _, name := range []string{"", "/jwt", "nested/jwt", "jwt/", "../login", "jwt%2Fother", "jwt?x=1", "a.b",
		"jwt\nrole", "jwt role", "jwt\u00e9", strings.Repeat("a", 65)} {
		if (OpenBaoInline{AuthMount: name, Role: "iori-human"}).Valid() || (OpenBaoInline{AuthMount: "jwt", Role: name}).Valid() {
			t.Errorf("accepted an invalid mount or role name %q", name)
		}
	}
	base, trust := newHandlerTest(t, http.MethodGet, http.StatusOK, `{}`)
	base.config.OpenBao = &OpenBaoInline{AuthMount: "jwt"}
	if _, err := NewHandler(base.config, trust, trust, trust, trust); !errors.Is(err, errRouteConfig) {
		t.Fatal("protected handler accepted an incomplete OpenBao profile")
	}
	workload := &workloadRouteFixture{handlerTrust: trust}
	if _, err := NewWorkloadHandler(base.config, workload, workload, workload, workload); !errors.Is(err, errRouteConfig) {
		t.Fatal("workload handler accepted an incomplete OpenBao profile")
	}
}

func TestProtectedHandlerAuthenticatesVaultResult(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		wantOuter int
	}{
		{"authoritative absence", http.StatusNotFound, `{"errors":[]}`, http.StatusOK},
		{"spoofed absence", http.StatusNotFound, `{"errors":["no handler for route"]}`, http.StatusServiceUnavailable},
		{"spoofed login response", http.StatusOK, `{"auth":{"client_token":"private"},"data":{}}`, http.StatusServiceUnavailable},
		{"redirect", http.StatusTemporaryRedirect, `{"errors":[]}`, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler, fixture := newHandlerTest(t, http.MethodGet, tc.status, tc.body)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, handlerRequest(t, fixture))
			if recorder.Code != tc.wantOuter || fixture.dispatched.Load() != 1 ||
				!slices.Equal(fixture.seen, []string{"authenticate", "proof", "fresh credential", "v_readconfig", "v_readconfigvalues", "projection", "consume"}) {
				t.Fatalf("unexpected result status %d, checks %v, dispatch count %d", recorder.Code, fixture.seen, fixture.dispatched.Load())
			}
			if tc.wantOuter == http.StatusOK {
				var reply Response
				if err := json.Unmarshal(recorder.Body.Bytes(), &reply); err != nil ||
					reply.AttemptID != handlerAttempt || reply.StatusCode != tc.status || string(reply.Body) != tc.body {
					t.Fatal("Vault absence was not bound to the admitted attempt")
				}
			} else if recorder.Body.String() != http.StatusText(tc.wantOuter)+"\n" {
				t.Fatal("guard failure copied protected upstream data")
			}
		})
	}
}

func TestProtectedHandlerFailsClosedBeforeVault(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		alter  func(*http.Request, *handlerTrust)
	}{
		{"unverified caller", http.StatusForbidden, func(r *http.Request, _ *handlerTrust) {
			r.TLS.VerifiedChains = nil
		}},
		{"duplicate credential", http.StatusUnauthorized, func(r *http.Request, _ *handlerTrust) {
			r.Header.Add(TokenHeader, "Bearer "+handlerToken)
		}},
		{"duplicate proof", http.StatusForbidden, func(r *http.Request, _ *handlerTrust) {
			r.Header.Add(ProofHeader, handlerProof)
		}},
		{"namespace swapped", http.StatusBadRequest, func(r *http.Request, _ *handlerTrust) {
			r.Header.Set(NamespaceHeader, "neighbor")
		}},
		{"escaped route alias", http.StatusBadRequest, func(r *http.Request, _ *handlerTrust) {
			r.URL.RawPath = strings.Replace(r.URL.Path, "/data/", "/d%61ta/", 1)
			r.RequestURI = r.URL.RequestURI()
		}},
		{"extra version parameter", http.StatusBadRequest, func(r *http.Request, _ *handlerTrust) {
			r.URL.RawQuery = "version=1&version=2"
			r.RequestURI = r.URL.RequestURI()
		}},
		{"inactive token", http.StatusUnauthorized, func(_ *http.Request, f *handlerTrust) {
			f.authErr = access.ErrUnauthenticated
		}},
		{"IAM denial", http.StatusForbidden, func(_ *http.Request, f *handlerTrust) {
			f.denyIAM = true
		}},
		{"changed projection", http.StatusServiceUnavailable, func(_ *http.Request, f *handlerTrust) {
			f.badProjection = true
		}},
		{"unknown replay commit", http.StatusServiceUnavailable, func(_ *http.Request, f *handlerTrust) {
			f.consumeErr = errors.New("fixture lost its WAL confirmation")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler, fixture := newHandlerTest(t, http.MethodGet, http.StatusNotFound, `{"errors":[]}`)
			request := handlerRequest(t, fixture)
			tc.alter(request, fixture)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			wantDenied := ""
			if fixture.denyIAM {
				wantDenied = handlerAttempt
			}
			if recorder.Code != tc.status || fixture.dispatched.Load() != 0 ||
				recorder.Header().Get(DeniedAttemptHeader) != wantDenied ||
				recorder.Body.String() != http.StatusText(tc.status)+"\n" || recorder.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("invalid operation got status %d and %d Vault requests", recorder.Code, fixture.dispatched.Load())
			}
		})
	}
}
