// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc"
)

func TestProtectedGatewayRotatesKanameTLSAndRejectsStaleConnections(t *testing.T) {
	first, next := systemKanameFixture(t), systemKanameFixture(t)
	first.publish(first.metricsGeneration(10))
	material := first.loadedMaterial()
	t.Setenv(metricsInstallationEnv, "install")
	t.Setenv(metricsClusterEnv, "iori-kind")
	t.Setenv(metricsRegistryEnv, "ed7daf76-3f52-48bf-ac9f-25f17d072f53")

	policy, closePolicy, err := material.runtimePolicy()
	if err != nil {
		t.Fatal(err)
	}
	defer closePolicy()
	rotating := policy.rotating
	if rotating == nil {
		t.Fatal("protected runtime selected the legacy authorization transport")
	}
	rotating.close()
	primary, catalog := &rotating.primary, &rotating.catalog
	primaryToken := gatewayKanameToken(t, primary.Audience, primary.PortalClientID, "usr-primary", "acc-primary")
	catalogToken := gatewayKanameToken(t, catalog.Audience, catalog.PortalClientID, "usr-catalog", "acc-catalog")
	var installed atomic.Pointer[gatewayKanameServerTLS]
	installed.Store(first.kanameServerTLS(100, kanameServerPeer))
	iam := grpc.NewServer()
	t.Cleanup(iam.Stop)
	iamv1.RegisterInternalIAMServiceServer(iam, gatewayKanameTestIAM{})
	iamv1.RegisterInternalSessionRevocationsServiceServer(iam, gatewayKanameTestIAM{})
	var requests, handshakes atomic.Int64
	var introspectionClientSerial, iamClientSerial atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			iamClientSerial.Store(r.TLS.PeerCertificates[0].SerialNumber.Int64())
			iam.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/internal/tokens/introspect" {
			introspectionClientSerial.Store(r.TLS.PeerCertificates[0].SerialNumber.Int64())
			token := r.FormValue("token")
			_, _ = fmt.Fprintf(w, `{"active":%t}`, token == primaryToken || token == catalogToken)
			return
		}
		if len(r.TLS.PeerCertificates) > 0 {
			w.Header().Set("X-Test-Client-Serial", r.TLS.PeerCertificates[0].SerialNumber.String())
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		handshakes.Add(1)
		return installed.Load().config(info.ServerName), nil
	}}
	server.StartTLS()
	t.Cleanup(server.Close)
	primary.IAMAddress = server.Listener.Addr().String()
	catalog.IAMAddress = primary.IAMAddress
	primary.IntrospectionURL = server.URL + "/internal/tokens/introspect"
	catalog.IntrospectionURL = primary.IntrospectionURL
	gateway, err := material.newRuntimeGateway(routeTestHosts, material.upstreams(), policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gateway.CloseIdleConnections)

	var reused atomic.Bool
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if info.Reused {
			reused.Store(true)
		}
	}})
	authorize := func(method, host, path, body, credential, subject, account string, want error) {
		t.Helper()
		r := httptest.NewRequest(method, "https://"+host+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+credential)
		route, ok := Match(routeTestHosts, r)
		if !ok {
			t.Fatalf("fixture has no route for %s %s", method, path)
		}
		got, err := gateway.authorize.Authorize(ctx, route, r)
		if !errors.Is(err, want) || want == nil && (got.outcome != permissionConfirmed || got.grant.subjectID != subject || got.grant.accountID != account) {
			t.Fatalf("authorization for %s returned outcome %d, subject %q, account %q, error %v", path, got.outcome, got.grant.subjectID, got.grant.accountID, err)
		}
	}
	primaryRoute := func(credential string, want error) {
		t.Helper()
		authorize(http.MethodGet, routeTestHosts.Primary, applications+"?projectId=prj-primary", "", credential, "user:usr-primary", "acc-primary", want)
	}
	catalogRoute := func(credential string, want error) {
		t.Helper()
		authorize(http.MethodPost, routeTestHosts.Kaname, serviceAccounts, `{"accountId":"acc-catalog"}`, credential, "user:usr-catalog", "acc-catalog", want)
	}
	proxy := func(serial string, allowed bool) {
		t.Helper()
		for _, backend := range []Backend{Login, Issuer, Catalog} {
			checkGatewayKanameProxy(t, gateway, backend, server.URL, serial, allowed)
		}
	}
	primaryRoute(primaryToken, nil)
	catalogRoute(catalogToken, nil)
	pooled := handshakes.Load()
	primaryRoute(primaryToken, nil)
	catalogRoute(catalogToken, nil)
	if !reused.Load() || handshakes.Load() != pooled {
		t.Fatal("fixture did not reuse the established authorization connections")
	}
	proxy("11", true)
	before := requests.Load()
	primaryRoute(catalogToken, ErrUnauthorized)
	catalogRoute(primaryToken, ErrUnauthorized)
	if requests.Load() != before {
		t.Fatal("wrong-audience credentials reached Kaname")
	}

	// The old Kaname peer is still serving, including its pooled connections.
	first.publish(next.metricsGeneration(20))
	primaryRoute(primaryToken, ErrUnavailable)
	catalogRoute(catalogToken, ErrUnavailable)
	proxy("", false)
	if requests.Load() != before {
		t.Fatal("gateway sent data using trust invalidated by the root change")
	}
	installed.Store(next.kanameServerTLS(200, "spiffe://kaname.local/ns/prt-kaname/sa/other"))
	primaryRoute(primaryToken, ErrUnavailable)
	proxy("", false)
	if requests.Load() != before {
		t.Fatal("gateway sent credentials to the wrong Kaname role")
	}
	installed.Store(next.kanameServerTLS(201, kanameServerPeer))
	primaryRoute(primaryToken, nil)
	catalogRoute(catalogToken, nil)
	proxy("21", true)
	if introspectionClientSerial.Load() != 22 || iamClientSerial.Load() != 22 {
		t.Fatal("both authorization transports must present the IAM leaf issued by the new CA")
	}
	first.publish(next.metricsGeneration(25))
	primaryRoute(primaryToken, nil)
	catalogRoute(catalogToken, nil)
	proxy("26", true)
	if introspectionClientSerial.Load() != 27 || iamClientSerial.Load() != 27 {
		t.Fatal("a same-root client certificate renewal left a pooled authorization connection stale")
	}

	bad := next.metricsGeneration(30)
	bad["kaname-ca.crt"] = append(append([]byte(nil), bad["kaname-ca.crt"]...), first.roots["kaname"].pem...)
	first.publish(bad)
	before = requests.Load()
	primaryRoute(primaryToken, ErrUnavailable)
	catalogRoute(catalogToken, ErrUnavailable)
	proxy("", false)
	mixed := next.metricsGeneration(40)
	mixed["iam.key"] = mixed["login.key"]
	first.publish(mixed)
	primaryRoute(primaryToken, ErrUnavailable)
	proxy("", false)
	mixedRoots := next.metricsGeneration(45)
	mixedRoots["kaname-ca.crt"] = first.roots["kaname"].pem
	first.publish(mixedRoots)
	primaryRoute(primaryToken, ErrUnavailable)
	proxy("", false)
	if requests.Load() != before {
		t.Fatal("invalid projected material was accepted on an established connection")
	}
	first.publish(next.metricsGeneration(50))
	primaryRoute(primaryToken, nil)
	catalogRoute(catalogToken, nil)
	proxy("51", true)
	authorize(http.MethodGet, routeTestHosts.Primary, applications+"?projectId=prj-catalog", "", primaryToken, "", "", ErrNotFound)
}

func checkGatewayKanameProxy(t *testing.T, gateway *Gateway, backend Backend, endpoint, serial string, allowed bool) {
	t.Helper()
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		r, err := http.NewRequestWithContext(t.Context(), method, endpoint, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := gateway.upstreams[backend].transport.RoundTrip(r)
		if (err == nil) != allowed {
			t.Fatalf("%s %s: allowed = %t, error %v", backend, method, allowed, err)
		}
		if response != nil {
			want := ""
			if backend == Login {
				want = serial
			}
			if got := response.Header.Get("X-Test-Client-Serial"); got != want || response.StatusCode != http.StatusNoContent {
				t.Errorf("%s %s: status %d, client serial %q, want %q", backend, method, response.StatusCode, got, want)
			}
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
		}
	}
}

func systemKanameFixture(t *testing.T) *runtimeFixture {
	t.Helper()
	f := newRuntimeFixture(t)
	for role := range f.roots {
		f.roots[role] = f.roots["backend"]
	}
	return f
}

type gatewayKanameServerTLS struct {
	public, internal *tls.Config
}

func (f *runtimeFixture) kanameServerTLS(serial int64, peer string) *gatewayKanameServerTLS {
	f.t.Helper()
	leaf := f.leaf(gatewayIdentityProfile{san: kanameInternalHost, usage: x509.ExtKeyUsageServerAuth}, serial)
	leaf.DNSNames = append(leaf.DNSNames, kanameKindHost)
	uri, err := url.Parse(peer)
	if err != nil {
		f.t.Fatal(err)
	}
	leaf.URIs = []*url.URL{uri}
	raw := make(map[string][]byte)
	f.issue(raw, "kaname-listener", leaf, "kaname", runtimeKey(f.t))
	certificate, err := tls.X509KeyPair(raw["kaname-listener.crt"], raw["kaname-listener.key"])
	if err != nil {
		f.t.Fatal(err)
	}
	public := &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}}
	internal := public.Clone()
	internal.ClientAuth = tls.RequireAndVerifyClientCert
	internal.ClientCAs = x509.NewCertPool()
	internal.ClientCAs.AddCert(f.roots["kaname"].cert)
	return &gatewayKanameServerTLS{public: public, internal: internal}
}

func (s *gatewayKanameServerTLS) config(serverName string) *tls.Config {
	if serverName == kanameInternalHost {
		return s.internal
	}
	return s.public
}

func gatewayKanameToken(t *testing.T, audience, client, subject, account string) string {
	t.Helper()
	now := time.Now()
	claims, err := json.Marshal(map[string]any{
		"iss": kanameKindIssuer, "aud": audience, "client_id": client,
		"sub": subject, "kaname_principal_id": subject, "kaname_principal_type": "user", "kaname_active_account": account,
		"jti": subject, "acr": "2", "auth_time": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(`{"alg":"EdDSA","typ":"at+jwt","kid":"test"}`)) + "." + encode(claims) + "." + encode([]byte("synthetic"))
}

type gatewayKanameTestIAM struct {
	iamv1.UnimplementedInternalIAMServiceServer
	iamv1.UnimplementedInternalSessionRevocationsServiceServer
}

func (gatewayKanameTestIAM) IsRevoked(context.Context, *iamv1.IsRevokedRequest) (*iamv1.IsRevokedResponse, error) {
	return &iamv1.IsRevokedResponse{}, nil
}

func (gatewayKanameTestIAM) Check(_ context.Context, request *iamv1.CheckRequest) (*iamv1.CheckResponse, error) {
	allowed := request.GetConsistency() == iamv1.CheckRequest_HIGHER_CONSISTENCY &&
		(request.GetSubjectId() == "user:usr-primary" && request.GetObject() == "project:prj-primary" && request.GetRelation() == "viewer" ||
			request.GetSubjectId() == "user:usr-catalog" && request.GetObject() == "account:acc-catalog" && request.GetRelation() == "service_account_creator")
	return &iamv1.CheckResponse{Allowed: allowed}, nil
}
