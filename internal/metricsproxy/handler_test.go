// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package metricsproxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/metricsattempt"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	registry "github.com/PRO-Robotech/iori/internal/observationregistry/contract"
	"github.com/PRO-Robotech/iori/internal/store"
)

type proxyAttempts func(context.Context, string, string, time.Time) (bool, error)

func (fn proxyAttempts) Consume(ctx context.Context, installation, request string, expires time.Time) (bool, error) {
	return fn(ctx, installation, request, expires)
}

type proxyReader func(context.Context, store.Address, appmetrics.Query, registry.Tenant, []appmetrics.RouteWindow) ([]appmetrics.Sample, error)

func (fn proxyReader) ReadBound(ctx context.Context, address store.Address, q appmetrics.Query, tenant registry.Tenant, windows []appmetrics.RouteWindow) ([]appmetrics.Sample, error) {
	return fn(ctx, address, q, tenant, windows)
}

type proxyFixture struct {
	trust   metricsgrant.Trust
	claims  metricsgrant.Claims
	address store.Address
	scope   Scope
	public  ed25519.PublicKey
	private ed25519.PrivateKey
}

func newProxyFixture(t *testing.T) proxyFixture {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Millisecond)
	trust := metricsgrant.Trust{InstallationID: "iori-test", ClusterID: "cluster-test", Origin: "https://iori.example.test"}
	target := metricsgrant.Target{AccountID: "owner-account", ProjectID: "owner-project", ApplicationID: "iap-00000000000000001",
		EnvironmentID: "ien-00000000000000002", Version: strings.Repeat("a", 64)}
	q := appmetrics.Query{Metric: appmetrics.HTTP5xxRate, Start: now.Unix() - 197, End: now.Unix() - 42, Step: 30}
	claims := metricsgrant.Claims{
		Origin: trust.Origin, Audience: metricsgrant.Audience, RequestID: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", InstallationID: trust.InstallationID,
		ClusterID: trust.ClusterID, Subject: "user:fixture", ClientID: "client-fixture", ActorAccount: "actor-account", Level: 1,
		Method: http.MethodGet, Path: "/iori/v1/environments/" + target.EnvironmentID + "/metrics", Action: metricsgrant.Action,
		Target: target, Query: q, QueryDigest: strings.Repeat("b", 64), IssuedMS: now.UnixMilli(), ExpiresMS: now.Add(8 * time.Second).UnixMilli(),
	}
	return proxyFixture{
		trust: trust, claims: claims, address: store.Address{AccountID: target.AccountID, ProjectID: target.ProjectID,
			ApplicationID: target.ApplicationID, EnvironmentID: target.EnvironmentID}, public: public, private: private,
		scope: Scope{Target: target, Tenant: registry.Tenant{AccountID: 17, ProjectID: 42},
			Windows: []appmetrics.RouteWindow{{Digest: strings.Repeat("c", 64), Start: q.Start, End: q.End}},
			Covered: []Interval{{Start: q.Start, End: q.End}}, ValidUntil: now.Add(time.Minute)},
	}
}

func signMetricsProof(t *testing.T, private ed25519.PrivateKey, claims any) string {
	t.Helper()
	proof, err := jwsv1.Sign(private, metricsgrant.Type, metricsgrant.KeyID(private.Public().(ed25519.PublicKey)), claims)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func (f proxyFixture) config(t *testing.T) Config {
	t.Helper()
	return Config{
		Trust: f.trust, Concurrency: 1,
		PublicKey: func() (ed25519.PublicKey, error) { return f.public, nil },
		Resolve: func(_ context.Context, env string, query appmetrics.Query) (Scope, error) {
			if env != f.claims.Target.EnvironmentID || query != f.claims.Query {
				t.Fatalf("resolved wrong operation: environment=%q query=%+v", env, query)
			}
			return f.scope, nil
		},
		Attempts: proxyAttempts(func(_ context.Context, _ string, _ string, _ time.Time) (bool, error) {
			t.Error("unexpected attempt consumption")
			return false, errors.New("unexpected attempt")
		}),
		Reader: proxyReader(func(_ context.Context, _ store.Address, _ appmetrics.Query, _ registry.Tenant, _ []appmetrics.RouteWindow) ([]appmetrics.Sample, error) {
			t.Error("unexpected backend read")
			return nil, appmetrics.ErrUnavailable
		}),
	}
}

func newMetricsHandler(t *testing.T, cfg Config) http.Handler {
	t.Helper()
	h, err := NewHandler(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func proxyRequest(t *testing.T, proof string, peer *tls.ConnectionState) *http.Request {
	t.Helper()
	body, err := json.Marshal(map[string]string{"proof": proof})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, Path, strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	r.TLS = peer
	return r
}

func expectProxyStatus(t *testing.T, h http.Handler, r *http.Request, want int) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || want != http.StatusOK && w.Body.Len() != 0 {
		t.Fatalf("Proxy status=%d body=%q headers=%v, want status=%d", w.Code, w.Body, w.Header(), want)
	}
	return w
}

func TestProxyKeepsVerifiedGatewayQueryTimeThroughTheRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newProxyFixture(t)
		issued := time.Now().Add(2 * metricsgrant.ClockSkew)
		f.claims.IssuedMS = issued.UnixMilli()
		f.claims.ExpiresMS = issued.Add(metricsgrant.Lifetime).UnixMilli()
		f.claims.Query.End = issued.Unix()
		f.scope.Windows[0].End = f.claims.Query.End
		f.scope.Covered[0].End = f.claims.Query.End
		cfg := f.config(t)
		resolve := cfg.Resolve
		var resolutions, reads int
		cfg.Resolve = func(ctx context.Context, env string, query appmetrics.Query) (Scope, error) {
			resolutions++
			if got, ok := metricsgrant.VerifiedQueryTime(ctx, env, query, time.Now()); !ok || !got.Equal(issued) {
				t.Fatal("projection did not receive the verified Gateway time")
			}
			return resolve(ctx, env, query)
		}
		cfg.Attempts = proxyAttempts(func(_ context.Context, _, _ string, expires time.Time) (bool, error) {
			if !expires.Equal(f.claims.ExpiresAt()) {
				t.Fatal("replay ledger received a changed expiration")
			}
			return true, nil
		})
		cfg.Reader = proxyReader(func(ctx context.Context, address store.Address, query appmetrics.Query, _ registry.Tenant, _ []appmetrics.RouteWindow) ([]appmetrics.Sample, error) {
			reads++
			if got, ok := metricsgrant.VerifiedQueryTime(ctx, address.EnvironmentID, query, time.Now()); !ok || !got.Equal(issued) || query.Valid(time.Now()) {
				t.Fatal("backend did not receive the exact query with its verified Gateway time")
			}
			return []appmetrics.Sample{}, nil
		})
		api := verifiedProxyPeer(t, metricsgrant.APICaller)
		proof := signMetricsProof(t, f.private, f.claims)
		h := newMetricsHandler(t, cfg)
		expectProxyStatus(t, h, proxyRequest(t, proof, api), http.StatusOK)
		bad := f.claims
		bad.Query.End++
		expectProxyStatus(t, h, proxyRequest(t, signMetricsProof(t, f.private, bad), api), http.StatusForbidden)
		if reads != 1 || resolutions != 3 {
			t.Fatalf("Proxy performed %d backend reads and %d projection resolutions", reads, resolutions)
		}
	})
}

func TestProxyRequiresVerifiedAPIClientAndProofOnlyPOST(t *testing.T) {
	f := newProxyFixture(t)
	proof := signMetricsProof(t, f.private, f.claims)
	now := time.Now()
	api := proxyPeer(t, metricsgrant.APICaller, x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(time.Hour))
	wrongName := proxyPeer(t, metricsgrant.GatewayCaller, x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(time.Hour))
	wrongUse := proxyPeer(t, metricsgrant.APICaller, x509.ExtKeyUsageServerAuth, now.Add(-time.Hour), now.Add(time.Hour))
	expired := proxyPeer(t, metricsgrant.APICaller, x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(-time.Minute))
	for name, peer := range map[string]*tls.ConnectionState{
		"plaintext": nil, "wrong service": wrongName, "wrong key purpose": wrongUse, "expired chain": expired,
		"unverified": {Version: tls.VersionTLS13, HandshakeComplete: true, PeerCertificates: api.PeerCertificates},
		"mismatched leaf": {Version: tls.VersionTLS13, HandshakeComplete: true, PeerCertificates: wrongName.PeerCertificates,
			VerifiedChains: api.VerifiedChains},
		"TLS 1.2": {Version: tls.VersionTLS12, HandshakeComplete: true, PeerCertificates: api.PeerCertificates, VerifiedChains: api.VerifiedChains},
	} {
		t.Run("peer/"+name, func(t *testing.T) {
			cfg := f.config(t)
			cfg.PublicKey = func() (ed25519.PublicKey, error) {
				t.Error("an unauthenticated peer reached proof verification")
				return nil, errors.New("unexpected key lookup")
			}
			expectProxyStatus(t, newMetricsHandler(t, cfg), proxyRequest(t, proof, peer), http.StatusForbidden)
		})
	}
	for name, change := range map[string]func(*http.Request){
		"wrong method":     func(r *http.Request) { r.Method = http.MethodGet },
		"wrong path":       func(r *http.Request) { r.URL.Path += "/" },
		"encoded path":     func(r *http.Request) { r.URL.RawPath = strings.ReplaceAll(Path, ":", "%3A") },
		"absolute target":  func(r *http.Request) { r.URL.Scheme, r.URL.Host = "https", "foreign.example.test" },
		"query":            func(r *http.Request) { r.URL.RawQuery = "tenant=17" },
		"bare query":       func(r *http.Request) { r.URL.ForceQuery = true },
		"user bearer":      func(r *http.Request) { r.Header.Set("Authorization", "Bearer synthetic") },
		"tenant header":    func(r *http.Request) { r.Header.Set("AccountID", "17") },
		"Gateway header":   func(r *http.Request) { r.Header.Set(metricsgrant.Header, proof) },
		"content encoding": func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") },
		"content type":     func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") },
		"duplicate type":   func(r *http.Request) { r.Header.Add("Content-Type", "application/json") },
		"chunked":          func(r *http.Request) { r.TransferEncoding = []string{"chunked"} },
		"trailers":         func(r *http.Request) { r.Trailer = http.Header{"Other": {"value"}} },
		"missing length":   func(r *http.Request) { r.ContentLength = -1 },
		"incorrect length": func(r *http.Request) { r.ContentLength++ },
	} {
		t.Run("request/"+name, func(t *testing.T) {
			cfg := f.config(t)
			cfg.PublicKey = func() (ed25519.PublicKey, error) {
				t.Error("invalid request envelope reached proof verification")
				return nil, errors.New("unexpected key lookup")
			}
			r := proxyRequest(t, proof, api)
			change(r)
			expectProxyStatus(t, newMetricsHandler(t, cfg), r, http.StatusBadRequest)
		})
	}
	for name, body := range map[string]string{
		"extra member":     `{"proof":"x","tenant":17}`,
		"duplicate member": `{"proof":"x","proof":"x"}`,
		"alias":            `{"Proof":"x"}`,
		"null":             `{"proof":null}`,
		"trailing bytes":   `{"proof":"x"} `,
		"truncated":        `{"proof":`,
		"oversize":         `{"proof":"` + strings.Repeat("x", 8192) + `"}`,
	} {
		t.Run("body/"+name, func(t *testing.T) {
			cfg := f.config(t)
			cfg.PublicKey = func() (ed25519.PublicKey, error) {
				t.Error("invalid request body reached proof verification")
				return nil, errors.New("unexpected key lookup")
			}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, Path, strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			r.TLS = api
			expectProxyStatus(t, newMetricsHandler(t, cfg), r, http.StatusBadRequest)
		})
	}
}

func TestProxyRejectsUntrustedOrExpiredProofBeforeResolvingScope(t *testing.T) {
	f := newProxyFixture(t)
	now := time.Now()
	api := proxyPeer(t, metricsgrant.APICaller, x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(time.Hour))
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongSignature, err := jwsv1.Sign(otherKey, metricsgrant.Type, metricsgrant.KeyID(f.public), f.claims)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*metricsgrant.Claims){
		"issuer":        func(c *metricsgrant.Claims) { c.Origin = "https://another.example.test" },
		"audience":      func(c *metricsgrant.Claims) { c.Audience = "iori-api" },
		"installation":  func(c *metricsgrant.Claims) { c.InstallationID = "another-installation" },
		"cluster":       func(c *metricsgrant.Claims) { c.ClusterID = "another-cluster" },
		"subject":       func(c *metricsgrant.Claims) { c.Subject = "service:fixture" },
		"action":        func(c *metricsgrant.Claims) { c.Action = "v_write" },
		"method":        func(c *metricsgrant.Claims) { c.Method = http.MethodPost },
		"path":          func(c *metricsgrant.Claims) { c.Path += "?target=foreign" },
		"query":         func(c *metricsgrant.Claims) { c.Query.Step = 0 },
		"query digest":  func(c *metricsgrant.Claims) { c.QueryDigest = "invalid" },
		"expired":       func(c *metricsgrant.Claims) { c.ExpiresMS = now.Add(-time.Second).UnixMilli() },
		"future-issued": func(c *metricsgrant.Claims) { c.IssuedMS = now.Add(2*metricsgrant.ClockSkew + time.Second).UnixMilli() },
		"long lifetime": func(c *metricsgrant.Claims) { c.ExpiresMS = c.IssuedMS + 11_000 },
	} {
		t.Run(name, func(t *testing.T) {
			claims := f.claims
			change(&claims)
			expectInvalidMetricsProof(t, f, api, signMetricsProof(t, f.private, claims))
		})
	}
	for name, proof := range map[string]string{
		"empty": "", "truncated": "not-a-compact-proof", "foreign signer": signMetricsProof(t, otherKey, f.claims),
		"bad signature with trusted key ID": wrongSignature,
		"extra claim": signMetricsProof(t, f.private, struct {
			metricsgrant.Claims
			Tenant int `json:"tenant"`
		}{f.claims, 17}),
	} {
		t.Run(name, func(t *testing.T) { expectInvalidMetricsProof(t, f, api, proof) })
	}
}

func expectInvalidMetricsProof(t *testing.T, f proxyFixture, peer *tls.ConnectionState, proof string) {
	t.Helper()
	cfg := f.config(t)
	cfg.Resolve = func(context.Context, string, appmetrics.Query) (Scope, error) {
		t.Error("untrusted proof reached scope resolution")
		return Scope{}, appmetrics.ErrUnavailable
	}
	expectProxyStatus(t, newMetricsHandler(t, cfg), proxyRequest(t, proof, peer), http.StatusForbidden)
}

func TestProxyVerifiesScopeBeforeConsumingTheAttempt(t *testing.T) {
	f := newProxyFixture(t)
	proof := signMetricsProof(t, f.private, f.claims)
	api := verifiedProxyPeer(t, metricsgrant.APICaller)
	for name, change := range map[string]func(*Scope){
		"owner account":   func(s *Scope) { s.Target.AccountID = "foreign" },
		"owner project":   func(s *Scope) { s.Target.ProjectID = "foreign" },
		"revision":        func(s *Scope) { s.Target.Version = strings.Repeat("d", 64) },
		"zero tenant":     func(s *Scope) { s.Tenant.ProjectID = 0 },
		"route unbound":   func(s *Scope) { s.Windows = nil },
		"scope expired":   func(s *Scope) { s.ValidUntil = time.Now().Add(-time.Second) },
		"short freshness": func(s *Scope) { s.ValidUntil = f.claims.ExpiresAt().Add(-time.Second) },
		"partial interval": func(s *Scope) {
			s.Covered = []Interval{{Start: f.claims.Query.Start + 1, End: f.claims.Query.Start + 30}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := f.config(t)
			scope := f.scope
			change(&scope)
			cfg.Resolve = func(context.Context, string, appmetrics.Query) (Scope, error) { return scope, nil }
			expectProxyStatus(t, newMetricsHandler(t, cfg), proxyRequest(t, proof, api), http.StatusForbidden)
		})
	}
	t.Run("projection unavailable", func(t *testing.T) {
		cfg := f.config(t)
		cfg.Resolve = func(context.Context, string, appmetrics.Query) (Scope, error) {
			return Scope{}, appmetrics.ErrUnavailable
		}
		expectProxyStatus(t, newMetricsHandler(t, cfg), proxyRequest(t, proof, api), http.StatusServiceUnavailable)
	})
	t.Run("signer key unavailable", func(t *testing.T) {
		cfg := f.config(t)
		cfg.PublicKey = func() (ed25519.PublicKey, error) { return nil, appmetrics.ErrUnavailable }
		cfg.Resolve = func(context.Context, string, appmetrics.Query) (Scope, error) {
			t.Error("scope resolved with unavailable signer key")
			return Scope{}, appmetrics.ErrUnavailable
		}
		expectProxyStatus(t, newMetricsHandler(t, cfg), proxyRequest(t, proof, api), http.StatusServiceUnavailable)
	})
}

func TestProxyDispatchesOnlyOnConfirmedFirstAttempt(t *testing.T) {
	f := newProxyFixture(t)
	proof := signMetricsProof(t, f.private, f.claims)
	api := verifiedProxyPeer(t, metricsgrant.APICaller)
	for name, tc := range map[string]struct {
		confirmed bool
		err       error
		status    int
	}{
		"spent":             {status: http.StatusForbidden},
		"storage offline":   {err: metricsattempt.ErrUnavailable, status: http.StatusServiceUnavailable},
		"permission denied": {err: metricsattempt.ErrPermissionDenied, status: http.StatusServiceUnavailable},
		"capacity reached":  {err: metricsattempt.ErrCapacity, status: http.StatusServiceUnavailable},
		"ambiguous write":   {confirmed: true, err: metricsattempt.ErrUnavailable, status: http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := f.config(t)
			calls := 0
			cfg.Attempts = proxyAttempts(func(ctx context.Context, installation, request string, expires time.Time) (bool, error) {
				calls++
				f.checkAttempt(t, ctx, installation, request, expires)
				return tc.confirmed, tc.err
			})
			expectProxyStatus(t, newMetricsHandler(t, cfg), proxyRequest(t, proof, api), tc.status)
			if calls != 1 {
				t.Fatalf("attempt calls=%d, want one", calls)
			}
		})
	}
}

func (f proxyFixture) checkAttempt(t *testing.T, ctx context.Context, installation, request string, expires time.Time) {
	t.Helper()
	deadline, ok := ctx.Deadline()
	if installation != f.trust.InstallationID || request != f.claims.RequestID || !expires.Equal(f.claims.ExpiresAt()) ||
		!ok || deadline.After(expires) || ctx.Err() != nil {
		t.Fatalf("unexpected attempt coordinates: installation=%q request=%q expiry=%v deadline=%v", installation, request, expires, deadline)
	}
}

func TestProxyRechecksTheAuthorityBeforeDispatchAndBeforeReply(t *testing.T) {
	f := newProxyFixture(t)
	proof := signMetricsProof(t, f.private, f.claims)
	api := verifiedProxyPeer(t, metricsgrant.APICaller)
	replacement, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	type authority struct {
		scope      Scope
		projectErr error
		key        ed25519.PublicKey
		keyErr     error
	}
	for _, before := range []bool{true, false} {
		phase := "after backend read"
		if before {
			phase = "after attempt consumption"
		}
		t.Run(phase, func(t *testing.T) {
			for name, change := range map[string]func(*authority){
				"key unavailable":   func(a *authority) { a.keyErr = appmetrics.ErrUnavailable },
				"key rotated":       func(a *authority) { a.key = replacement },
				"scope unavailable": func(a *authority) { a.projectErr = appmetrics.ErrUnavailable },
				"scope owner":       func(a *authority) { a.scope.Target.AccountID = "foreign" },
				"scope revision":    func(a *authority) { a.scope.Target.Version = strings.Repeat("d", 64) },
				"scope tenant":      func(a *authority) { a.scope.Tenant.AccountID++ },
				"scope windows":     func(a *authority) { a.scope.Windows[0].End-- },
				"scope coverage":    func(a *authority) { a.scope.Covered[0].End-- },
				"scope expiration":  func(a *authority) { a.scope.ValidUntil = time.Now() },
			} {
				t.Run(name, func(t *testing.T) {
					configured := authority{scope: f.scope, key: f.public}
					cfg := f.config(t)
					consumed, reads := 0, 0
					cfg.PublicKey = func() (ed25519.PublicKey, error) { return configured.key, configured.keyErr }
					cfg.Resolve = func(context.Context, string, appmetrics.Query) (Scope, error) {
						scope := configured.scope
						scope.Windows, scope.Covered = slices.Clone(scope.Windows), slices.Clone(scope.Covered)
						return scope, configured.projectErr
					}
					cfg.Attempts = proxyAttempts(func(ctx context.Context, install, request string, expires time.Time) (bool, error) {
						consumed++
						f.checkAttempt(t, ctx, install, request, expires)
						if before {
							change(&configured)
						}
						return true, nil
					})
					cfg.Reader = proxyReader(func(_ context.Context, _ store.Address, q appmetrics.Query, _ registry.Tenant, _ []appmetrics.RouteWindow) ([]appmetrics.Sample, error) {
						reads++
						if !before {
							change(&configured)
						}
						return []appmetrics.Sample{{Timestamp: q.Start + q.Step, Value: 1}}, nil
					})
					configured.scope.Windows, configured.scope.Covered = slices.Clone(f.scope.Windows), slices.Clone(f.scope.Covered)
					expectProxyStatus(t, newMetricsHandler(t, cfg), proxyRequest(t, proof, api), http.StatusServiceUnavailable)
					if consumed != 1 || before && reads != 0 || !before && reads != 1 {
						t.Fatalf("unexpected effects: spent=%d backend reads=%d", consumed, reads)
					}
				})
			}
		})
	}
}

func TestProxyReturnsOnlyCompleteConfirmedIntervals(t *testing.T) {
	f := newProxyFixture(t)
	q := f.claims.Query
	f.scope.Covered = []Interval{{Start: q.Start + 3, End: q.Start + 90}, {Start: q.Start + 111, End: q.Start + 150}}
	api := verifiedProxyPeer(t, metricsgrant.APICaller)
	cfg := f.config(t)
	reads, attempts := 0, 0
	cfg.Attempts = proxyAttempts(func(ctx context.Context, install, request string, expires time.Time) (bool, error) {
		attempts++
		f.checkAttempt(t, ctx, install, request, expires)
		return true, nil
	})
	cfg.Reader = proxyReader(func(ctx context.Context, address store.Address, query appmetrics.Query, tenant registry.Tenant, windows []appmetrics.RouteWindow) ([]appmetrics.Sample, error) {
		reads++
		if ctx.Err() != nil || attempts != 1 || address != f.address || query != q || tenant != f.scope.Tenant || !slices.Equal(windows, f.scope.Windows) {
			t.Fatalf("wrong backend read: address=%+v query=%+v tenant=%+v windows=%+v", address, query, tenant, windows)
		}
		return []appmetrics.Sample{
			{Timestamp: q.Start + 30, Value: 1}, {Timestamp: q.Start + 60, Value: 0}, {Timestamp: q.Start + 90, Value: 3},
			{Timestamp: q.Start + 120, Value: 4}, {Timestamp: q.Start + 150, Value: 5},
		}, nil
	})
	proof := signMetricsProof(t, f.private, f.claims)
	w := expectProxyStatus(t, newMetricsHandler(t, cfg), proxyRequest(t, proof, api), http.StatusOK)
	want := result{RequestID: f.claims.RequestID, Coverage: []appmetrics.Interval{
		{Start: q.Start + 30, End: q.Start + 90}, {Start: q.Start + 120, End: q.Start + 150},
	}, Samples: []appmetrics.Sample{
		{Timestamp: q.Start + 60, Value: 0}, {Timestamp: q.Start + 90, Value: 3}, {Timestamp: q.Start + 150, Value: 5},
	}}
	expected, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if reads != 1 || w.Header().Get("Content-Type") != "application/json" || w.Body.String() != string(expected) {
		t.Fatalf("unexpected result: attempts=%d reads=%d result=%s, want %s", attempts, reads, w.Body, expected)
	}
}

func TestProxyRejectsInvalidBackendSamples(t *testing.T) {
	f := newProxyFixture(t)
	proof := signMetricsProof(t, f.private, f.claims)
	api := verifiedProxyPeer(t, metricsgrant.APICaller)
	q := f.claims.Query
	onGrid := q.Start + q.Step
	for name, rows := range map[string][]appmetrics.Sample{
		"null": nil, "at left edge": {{Timestamp: q.Start, Value: 1}}, "off grid": {{Timestamp: onGrid + 1, Value: 1}},
		"after end":    {{Timestamp: q.Start + 6*q.Step, Value: 1}},
		"duplicate":    {{Timestamp: onGrid, Value: 1}, {Timestamp: onGrid, Value: 2}},
		"out of order": {{Timestamp: onGrid + q.Step, Value: 1}, {Timestamp: onGrid, Value: 1}},
		"negative":     {{Timestamp: onGrid, Value: -1}},
		"infinity":     {{Timestamp: onGrid, Value: math.Inf(1)}},
		"NaN":          {{Timestamp: onGrid, Value: math.NaN()}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := f.config(t)
			cfg.Attempts = proxyAttempts(func(context.Context, string, string, time.Time) (bool, error) { return true, nil })
			cfg.Reader = proxyReader(func(context.Context, store.Address, appmetrics.Query, registry.Tenant, []appmetrics.RouteWindow) ([]appmetrics.Sample, error) {
				return rows, nil
			})
			expectProxyStatus(t, newMetricsHandler(t, cfg), proxyRequest(t, proof, api), http.StatusServiceUnavailable)
		})
	}
	t.Run("backend failed with samples", func(t *testing.T) {
		cfg := f.config(t)
		cfg.Attempts = proxyAttempts(func(context.Context, string, string, time.Time) (bool, error) { return true, nil })
		cfg.Reader = proxyReader(func(context.Context, store.Address, appmetrics.Query, registry.Tenant, []appmetrics.RouteWindow) ([]appmetrics.Sample, error) {
			return []appmetrics.Sample{{Timestamp: onGrid, Value: 1}}, appmetrics.ErrUnavailable
		})
		expectProxyStatus(t, newMetricsHandler(t, cfg), proxyRequest(t, proof, api), http.StatusServiceUnavailable)
	})
}

func TestProxyStopsAtAPIPeerCutoffEvenWithLiveProof(t *testing.T) {
	for _, stage := range []string{"consume", "backend"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newProxyFixture(t)
				proof := signMetricsProof(t, f.private, f.claims)
				now := time.Now()
				cutoff := now.Add(time.Second)
				api := proxyPeer(t, metricsgrant.APICaller, x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), cutoff)
				cfg := f.config(t)
				late := func(ctx context.Context) {
					t.Helper()
					if until, ok := ctx.Deadline(); !ok || !until.Equal(cutoff) {
						t.Fatalf("operation did not inherit peer cutoff: %v", until)
					}
					<-ctx.Done()
					if !errors.Is(ctx.Err(), context.DeadlineExceeded) || !time.Now().Before(f.claims.ExpiresAt()) {
						t.Fatal("peer expiry did not cancel an otherwise authorized operation")
					}
				}
				consumed, reads := 0, 0
				cfg.Attempts = proxyAttempts(func(ctx context.Context, _, _ string, expires time.Time) (bool, error) {
					consumed++
					if !expires.Equal(f.claims.ExpiresAt()) {
						t.Fatal("cutoff shortened global replay retention")
					}
					if stage == "consume" {
						late(ctx)
					}
					return true, nil
				})
				cfg.Reader = proxyReader(func(ctx context.Context, _ store.Address, q appmetrics.Query, _ registry.Tenant, _ []appmetrics.RouteWindow) ([]appmetrics.Sample, error) {
					reads++
					late(ctx)
					return []appmetrics.Sample{{Timestamp: q.Start + q.Step, Value: 1}}, nil
				})
				handler := newMetricsHandler(t, cfg)
				expectProxyStatus(t, handler, proxyRequest(t, proof, api), http.StatusServiceUnavailable)
				expectProxyStatus(t, handler, proxyRequest(t, proof, api), http.StatusForbidden)
				if consumed != 1 || (reads == 1) != (stage == "backend") || reads > 1 {
					t.Fatalf("attempts %d, backend reads %d", consumed, reads)
				}
			})
		})
	}
}

func TestProxyDropsBackendResultOnProofExpiry(t *testing.T) {
	f := newProxyFixture(t)
	f.claims.ExpiresMS = time.Now().Add(1500 * time.Millisecond).UnixMilli()
	proof := signMetricsProof(t, f.private, f.claims)
	api := verifiedProxyPeer(t, metricsgrant.APICaller)
	cfg := f.config(t)
	cfg.Attempts = proxyAttempts(func(context.Context, string, string, time.Time) (bool, error) { return true, nil })
	reads := 0
	cfg.Reader = proxyReader(func(ctx context.Context, _ store.Address, q appmetrics.Query, _ registry.Tenant, _ []appmetrics.RouteWindow) ([]appmetrics.Sample, error) {
		reads++
		select {
		case <-ctx.Done():
			if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Fatalf("unexpected backend deadline: %v", ctx.Err())
			}
		case <-time.After(3 * time.Second):
			t.Fatal("backend context outlived proof")
		}
		return []appmetrics.Sample{{Timestamp: q.Start + q.Step, Value: 1}}, nil
	})
	expectProxyStatus(t, newMetricsHandler(t, cfg), proxyRequest(t, proof, api), http.StatusServiceUnavailable)
	if reads != 1 {
		t.Fatalf("backend reads=%d, want one", reads)
	}
}
