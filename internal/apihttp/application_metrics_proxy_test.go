// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/metricsproxy"
	"github.com/PRO-Robotech/iori/internal/observationregistry/contract"
	"github.com/PRO-Robotech/iori/internal/platformgateway"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestEmbeddedPortalApplicationMetricsRequiresProofForPrivateProxy(t *testing.T) {
	const origin = "https://iori.example.test"
	trust := metricsgrant.Trust{InstallationID: "instance-1", ClusterID: "iori-kind", Origin: origin}
	roots, issue := metricsTestIdentities(t)
	proxy, err := metricsproxy.NewClient(trust, "https://proxy.invalid", issue(metricsgrant.APICaller, x509.ExtKeyUsageClientAuth), roots)
	if err != nil {
		t.Fatal(err)
	}
	end := time.Now().Unix()
	for _, tc := range []struct {
		name                      string
		granted, visible          bool
		status, apiCalls, lookups int
	}{
		{"exact grant without Gateway proof", true, true, http.StatusServiceUnavailable, 1, 2},
		{"visibility alone", false, true, http.StatusForbidden, 0, 0},
		{"hidden environment", false, false, http.StatusNotFound, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gatewayIAM := &metricsAuthorization{t: t, audience: origin, initial: tc.granted, visible: tc.visible}
			apiIAM := &metricsAuthorization{t: t, audience: origin, initial: tc.granted, visible: tc.visible}
			repo := &metricsRepository{address: metricsAddress}
			api := metricsReaderEdge(t, apiIAM, repo, proxy)
			var apiCalls int
			dispatcher, err := platformgateway.NewPortalReadDispatcher(origin, gatewayIAM, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				apiCalls++
				if r.TLS != nil || len(r.Header.Values(metricsgrant.Header)) != 0 {
					t.Fatal("embedded read acquired a Gateway identity or proof")
				}
				api.ServeHTTP(w, r)
			}))
			if err != nil {
				t.Fatal(err)
			}
			client, err := ioriclient.NewLocalReader(origin, func(context.Context) (ioriclient.Credential, error) {
				return ioriclient.Credential{Bearer: "verified-metrics-bearer", SubjectID: "user:usr-00000000000000005", ClientID: "portal"}, nil
			}, dispatcher)
			if err != nil {
				t.Fatal(err)
			}
			ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GetConn: func(hostPort string) {
				t.Fatalf("embedded read attempted an outbound connection to %s without proof", hostPort)
			}})
			query := appmetrics.Query{Metric: appmetrics.RequestRate, Start: end - 300, End: end, Step: 30}
			series, meta, err := client.ReadApplicationMetrics(ctx, metricsAddress.EnvironmentID, query)
			var apiErr *ioriclient.APIError
			if !errors.As(err, &apiErr) || apiErr.HTTPStatus != tc.status || meta.HTTPStatus != tc.status || len(series.Samples) != 0 ||
				gatewayIAM.authenticated != 1 || apiIAM.authenticated != tc.apiCalls || apiCalls != tc.apiCalls || repo.reads != tc.lookups {
				t.Fatalf("HTTP %d, error %v, samples %v, Gateway auth %d, API auth %d, API calls %d, environment lookups %d",
					meta.HTTPStatus, err, series.Samples, gatewayIAM.authenticated, apiIAM.authenticated, apiCalls, repo.reads)
			}
		})
	}
}

func TestApplicationMetricsUsesAuthenticatedGatewayQueryTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		roots, issue := metricsTestIdentities(t)
		gateway := issue(metricsgrant.GatewayCaller, x509.ExtKeyUsageClientAuth)
		leaf, err := x509.ParseCertificate(gateway.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		if err != nil {
			t.Fatal(err)
		}
		peer := &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true,
			PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: chains}
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		trust := metricsgrant.Trust{InstallationID: "instance-1", ClusterID: "iori-kind", Origin: "https://iori.example.test"}
		for _, tc := range []struct {
			name             string
			peer             *tls.ConnectionState
			proof            bool
			lead             time.Duration
			allowed, visible bool
			waitForCutoff    bool
			status, checks   int
		}{
			{name: "one second", peer: peer, proof: true, lead: time.Second, allowed: true, status: http.StatusOK, checks: 2},
			{name: "two seconds", peer: peer, proof: true, lead: 2 * time.Second, allowed: true, status: http.StatusOK, checks: 2},
			{name: "beyond allowed skew", peer: peer, proof: true, lead: 2*time.Second + time.Millisecond, allowed: true, status: http.StatusBadRequest},
			{name: "ordinary request", lead: time.Second, visible: true, status: http.StatusBadRequest},
			{name: "untrusted proof header", proof: true, lead: 2 * time.Second, allowed: true, status: http.StatusForbidden},
			{name: "Gateway visibility with clock skew", peer: peer, lead: time.Second, visible: true, status: http.StatusForbidden, checks: 2},
			{name: "environment hidden after Gateway lookup", peer: peer, lead: time.Second, status: http.StatusNotFound, checks: 2},
			{name: "API access granted after Gateway lookup", peer: peer, allowed: true, status: http.StatusForbidden, checks: 1},
			{name: "API access granted with a future end", peer: peer, lead: time.Second, allowed: true, status: http.StatusForbidden, checks: 1},
			// A canceled read exits before rechecking access, without another IAM call.
			{name: "Gateway trust ends with the read outstanding", peer: peer, proof: true, allowed: true, waitForCutoff: true, status: http.StatusServiceUnavailable, checks: 1},
		} {
			cutoff := now.Add(time.Second).UTC()
			if tc.waitForCutoff {
				policy := fmt.Sprintf(`{"from":"%s","next":"%x","previous":"%x","until":"%s"}`,
					now.Add(-time.Minute).UTC().Format(time.RFC3339Nano), sha256.Sum256([]byte("new system key")),
					sha256.Sum256(chains[0][1].Raw), cutoff.Format(time.RFC3339Nano))
				t.Setenv("IORI_SYSTEM_CA_ROTATION", policy)
			}
			issued := now.Add(tc.lead)
			q := appmetrics.Query{Metric: appmetrics.RequestRate, Start: issued.Unix() - 300, End: issued.Unix(), Step: 30}
			rawQuery := url.Values{"metric": {q.Metric}, "start": {strconv.FormatInt(q.Start, 10)},
				"end": {strconv.FormatInt(q.End, 10)}, "step": {strconv.FormatInt(q.Step, 10)}}.Encode()
			path := "/iori/v1/environments/" + metricsAddress.EnvironmentID + "/metrics"
			r := httptest.NewRequest(http.MethodGet, trust.Origin+path+"?"+rawQuery, nil)
			r.TLS = tc.peer
			r.Header.Set("Authorization", "Bearer verified-metrics-bearer")
			if tc.proof {
				digest := sha256.Sum256([]byte(rawQuery))
				claims := metricsgrant.Claims{Origin: trust.Origin, Audience: metricsgrant.Audience,
					InstallationID: trust.InstallationID, ClusterID: trust.ClusterID, RequestID: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
					Subject: "user:usr-00000000000000005", ClientID: "portal", Level: 2,
					Method: http.MethodGet, Path: path, Action: metricsgrant.Action, Query: q, QueryDigest: hex.EncodeToString(digest[:]),
					Target: metricsgrant.Target{AccountID: metricsAddress.AccountID, ProjectID: metricsAddress.ProjectID,
						ApplicationID: metricsAddress.ApplicationID, EnvironmentID: metricsAddress.EnvironmentID, Version: strings.Repeat("a", 64)},
					IssuedMS: issued.UnixMilli(), ExpiresMS: issued.Add(metricsgrant.Lifetime).UnixMilli()}
				proof, err := jwsv1.Sign(private, metricsgrant.Type, metricsgrant.KeyID(public), claims)
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set(metricsgrant.Header, proof)
			}
			iam := &metricsAuthorization{t: t, audience: trust.Origin, initial: tc.allowed, visible: tc.visible}
			reads := 0
			edge := metricsTestEdge(t, iam, &metricsRepository{address: metricsAddress}, func(ctx context.Context, addr store.Address, query appmetrics.Query) ([]appmetrics.Sample, error) {
				reads++
				if _, _, ok := metricsgrant.Forward(ctx, trust, query, time.Now()); !ok || addr != metricsAddress || query != q {
					t.Fatalf("%s did not preserve the signed request for Proxy forwarding", tc.name)
				}
				if tc.waitForCutoff {
					if until, ok := ctx.Deadline(); !ok || !until.Equal(cutoff) {
						t.Fatalf("wrong relay deadline: %v", until)
					}
					<-ctx.Done()
					return []appmetrics.Sample{{Timestamp: q.Start, Value: 42}}, nil
				}
				return []appmetrics.Sample{}, nil
			})
			w := httptest.NewRecorder()
			edge.ServeHTTP(w, r)
			wantReads := 0
			if tc.status == http.StatusOK || tc.waitForCutoff {
				wantReads = 1
			}
			if tc.waitForCutoff && strings.Contains(w.Body.String(), "samples") {
				t.Fatal("exposed late metrics to a retired Gateway")
			}
			if w.Code != tc.status || len(iam.checks) != tc.checks || reads != wantReads {
				t.Fatalf("%s: HTTP %d, IAM checks %v, backend reads %d, body %s", tc.name, w.Code, iam.checks, reads, w.Body)
			}
		}
	})
}

// The SDK, Gateway, API, service and two private Proxy listeners use the real
// wire protocol. IAM, registration, the route registry, the shared ledger
// and the final VictoriaLogs read are test doubles.
func TestApplicationMetricsProtectedPath(t *testing.T) {
	for _, tc := range []struct {
		name                                        string
		deny, revoke, changed, foreignServer, empty bool
		status, consumes, reads                     int
	}{
		{name: "delegated reader", status: 200, consumes: 1, reads: 1},
		{name: "empty observations with a coverage gap", empty: true, status: 200, consumes: 1, reads: 1},
		{name: "visibility alone", deny: true, status: 403},
		{name: "Kaname revoked after read", revoke: true, status: 401, consumes: 1, reads: 1},
		{name: "different projection at Proxy", changed: true, status: 503},
		{name: "different API under same root", foreignServer: true, status: 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roots, issue := metricsTestIdentities(t)
			apiClient := issue(metricsgrant.APICaller, x509.ExtKeyUsageClientAuth)
			gatewayClient := issue(metricsgrant.GatewayCaller, x509.ExtKeyUsageClientAuth)
			server := func(identity string, handler http.Handler) *httptest.Server {
				s := httptest.NewUnstartedServer(handler)
				s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{issue(identity, x509.ExtKeyUsageServerAuth)}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
				t.Cleanup(s.Close)
				s.StartTLS()
				return s
			}
			front := httptest.NewUnstartedServer(nil)
			t.Cleanup(front.Close)
			hosts := platformgateway.Hosts{Primary: front.Listener.Addr().String(), Registration: "registration.example.test", Vault: "vault.example.test", Kaname: "kaname.example.test:9096"}
			trust := metricsgrant.Trust{InstallationID: "instance-1", ClusterID: "iori-kind", Origin: "https://" + hosts.Primary}
			gatewayKey, signer, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			end := time.Now().Unix() - 60
			q := appmetrics.Query{Metric: appmetrics.RequestRate, Start: end - 300, End: end, Step: 30}
			target := metricsgrant.Target{AccountID: metricsAddress.AccountID, ProjectID: metricsAddress.ProjectID, ApplicationID: metricsAddress.ApplicationID, EnvironmentID: metricsAddress.EnvironmentID, Version: strings.Repeat("a", 64)}
			scope := metricsproxy.Scope{Target: target, Tenant: contract.Tenant{AccountID: 7, ProjectID: 8}, ValidUntil: time.Now().Add(time.Minute),
				Windows: []appmetrics.RouteWindow{{Digest: strings.Repeat("b", 64), Start: q.Start + 1, End: q.End}},
				Covered: []metricsproxy.Interval{{Start: q.Start + 1, End: q.End}},
			}
			if tc.changed {
				scope.Target.Version = strings.Repeat("f", 64)
			}
			attempts := &metricsTestAttempts{}
			var reads, issued, apiCalls atomic.Int32
			want := appmetrics.Sample{Timestamp: q.Start + 2*q.Step, Value: 12.5}
			cfg := metricsproxy.Config{Trust: trust, Concurrency: 2, Attempts: attempts,
				PublicKey: func() (ed25519.PublicKey, error) { return gatewayKey, nil },
				Resolve: func(_ context.Context, env string, query appmetrics.Query) (metricsproxy.Scope, error) {
					if env != target.EnvironmentID || query != q {
						t.Error("incorrect Proxy lookup")
					}
					return scope, nil
				},
				Reader: metricsTestReadBound(func(_ context.Context, a store.Address, query appmetrics.Query, tenant contract.Tenant, windows []appmetrics.RouteWindow) ([]appmetrics.Sample, error) {
					reads.Add(1)
					if a != metricsAddress || query != q || tenant != scope.Tenant || !slices.Equal(windows, scope.Windows) {
						t.Error("backend scope differs from evidence")
					}
					if tc.empty {
						return []appmetrics.Sample{}, nil
					}
					return []appmetrics.Sample{{Timestamp: q.Start + q.Step, Value: 33}, want}, nil
				}),
			}
			backend, err := metricsproxy.NewHandler(cfg)
			if err != nil {
				t.Fatal(err)
			}
			envelope := make(chan []byte, 1)
			proxy := server(metricsgrant.ProxyIdentity, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, err := io.ReadAll(r.Body)
				if err != nil || r.Header.Get("Authorization") != "" || bytes.Contains(raw, []byte("verified-metrics-bearer")) {
					t.Error("unexpected bearer or broken private request")
				}
				select {
				case envelope <- raw:
				default:
					t.Error("unexpected automatic replay")
				}
				r.Body = io.NopCloser(bytes.NewReader(raw))
				backend.ServeHTTP(w, r)
			}))
			private, err := metricsproxy.NewClient(trust, proxy.URL, apiClient, roots)
			if err != nil {
				t.Fatal(err)
			}
			// Delegated access to an environment owned by another account.
			const active = "acc-00000000000000006"
			gatewayIAM := &metricsAuthorization{t: t, audience: trust.Origin, account: active, initial: !tc.deny, visible: true}
			apiIAM := &metricsAuthorization{t: t, audience: trust.Origin, account: active, initial: !tc.deny, visible: true}
			if tc.revoke {
				apiIAM.afterErr = access.ErrUnauthenticated
			}
			edge := metricsReaderEdge(t, apiIAM, &metricsRepository{address: metricsAddress}, metricsCoveredTestReader{private, apiIAM})
			identity := metricsgrant.APIIdentity
			if tc.foreignServer {
				identity = metricsgrant.ProxyIdentity
			}
			api := server(identity, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				apiCalls.Add(1)
				if (r.Header.Get(metricsgrant.Header) != "") == tc.deny {
					t.Error("proof does not match actual authorization")
				}
				edge.ServeHTTP(w, r)
			}))
			upstream := platformgateway.Upstream{Origin: api.URL, TLS: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{gatewayClient}}}
			gateway, err := platformgateway.NewWithMetricsProof(hosts, map[platformgateway.Backend]platformgateway.Upstream{
				platformgateway.Iori: upstream, platformgateway.Login: upstream, platformgateway.Issuer: upstream, platformgateway.Catalog: upstream,
			}, platformgateway.NewPolicy(gatewayIAM, nil), platformgateway.MetricsAdmission{
				Trust: trust, Target: func(_ context.Context, env string, query appmetrics.Query) (metricsgrant.Target, time.Time, error) {
					if env != target.EnvironmentID || query != q {
						t.Error("incorrect Gateway lookup")
					}
					return target, scope.ValidUntil, nil
				},
				SigningKey: func() (ed25519.PrivateKey, error) { issued.Add(1); return signer, nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(gateway.CloseIdleConnections)
			front.Config.Handler = gateway
			front.StartTLS()
			userRoots := x509.NewCertPool()
			userRoots.AddCert(front.Certificate())
			sdk, err := ioriclient.New(ioriclient.Config{Origin: front.URL, Roots: userRoots, Credentials: func(context.Context) (ioriclient.Credential, error) {
				return ioriclient.Credential{Bearer: "verified-metrics-bearer", SubjectID: "user:usr-00000000000000005", ClientID: "portal"}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(sdk.CloseIdleConnections)
			series, meta, err := sdk.ReadApplicationMetrics(t.Context(), target.EnvironmentID, q)
			front.Close()
			api.Close()
			proxy.Close()
			if meta.HTTPStatus != tc.status || (err == nil) != (tc.status == 200) || int(reads.Load()) != tc.reads || int(attempts.calls.Load()) != tc.consumes ||
				(issued.Load() == 0) != tc.deny || (apiCalls.Load() == 0) != tc.foreignServer {
				t.Fatalf("HTTP %d error %v, issued=%d API=%d consumed=%d read=%d, Gateway checks=%v API checks=%v", meta.HTTPStatus, err, issued.Load(), apiCalls.Load(), attempts.calls.Load(), reads.Load(), gatewayIAM.checks, apiIAM.checks)
			}
			if tc.status != 200 {
				if len(series.Samples) != 0 {
					t.Fatal("unauthorized series escaped")
				}
				return
			}
			expected := []appmetrics.Sample{want}
			if tc.empty {
				expected = []appmetrics.Sample{}
			}
			if series.Query != q || series.Samples == nil || !slices.Equal(series.Samples, expected) ||
				!slices.Equal(series.Coverage, []appmetrics.Interval{{Start: q.Start + q.Step, End: q.End}}) ||
				!slices.Equal(gatewayIAM.checks, []string{metricsgrant.Action}) || !slices.Equal(apiIAM.checks, []string{metricsgrant.Action, metricsgrant.Action}) {
				t.Fatal("missing authorization, partial bucket or wrong series")
			}
			raw := <-envelope
			var input struct {
				Proof string `json:"proof"`
			}
			if json.Unmarshal(raw, &input) != nil {
				t.Fatal("malformed envelope")
			}
			claims, ok := metricsgrant.Verify(input.Proof, trust, gatewayKey, time.Now())
			if !ok || claims.Target != target || claims.ActorAccount != active {
				t.Fatal("invalid delegated proof")
			}
			replica, err := metricsproxy.NewHandler(cfg)
			if err != nil {
				t.Fatal(err)
			}
			other := server(metricsgrant.ProxyIdentity, replica)
			transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{apiClient}, MinVersion: tls.VersionTLS13}}
			t.Cleanup(transport.CloseIdleConnections)
			client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
			res, err := client.Post(other.URL+metricsproxy.Path, "application/json", bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != http.StatusForbidden || reads.Load() != 1 || attempts.calls.Load() != 2 {
				t.Fatalf("second Proxy HTTP %d, consumes %d, reads %d", res.StatusCode, attempts.calls.Load(), reads.Load())
			}
		})
	}
}

type metricsCoveredTestReader struct {
	*metricsproxy.Client
	iam *metricsAuthorization
}

func (r metricsCoveredTestReader) ReadCovered(ctx context.Context, a store.Address, q appmetrics.Query) (appmetrics.Series, error) {
	rows, err := r.Client.ReadCovered(ctx, a, q)
	r.iam.active = true
	return rows, err
}

type metricsTestReadBound func(context.Context, store.Address, appmetrics.Query, contract.Tenant, []appmetrics.RouteWindow) ([]appmetrics.Sample, error)

func (f metricsTestReadBound) ReadBound(ctx context.Context, a store.Address, q appmetrics.Query, t contract.Tenant, w []appmetrics.RouteWindow) ([]appmetrics.Sample, error) {
	return f(ctx, a, q, t, w)
}

type metricsTestAttempts struct {
	used  sync.Map
	calls atomic.Int32
}

func (a *metricsTestAttempts) Consume(_ context.Context, installation, id string, _ time.Time) (bool, error) {
	a.calls.Add(1)
	_, used := a.used.LoadOrStore([2]string{installation, id}, struct{}{})
	return !used, nil
}

func metricsTestIdentities(t *testing.T) (*x509.CertPool, func(string, x509.ExtKeyUsage) tls.Certificate) {
	t.Helper()
	now := time.Now()
	serial := int64(1)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "metrics test root"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return roots, func(identity string, usage x509.ExtKeyUsage) tls.Certificate {
		t.Helper()
		uri, err := url.Parse(identity)
		if err != nil {
			t.Fatal(err)
		}
		serial++
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, URIs: []*url.URL{uri}}
		if usage == x509.ExtKeyUsageServerAuth {
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := x509.CreateCertificate(rand.Reader, leaf, ca, public, priv)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: private}
	}
}
