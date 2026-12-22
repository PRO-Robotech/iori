// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package metricsproxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
)

func proxyCertificate(t *testing.T, uri string, usage x509.ExtKeyUsage, from, until time.Time) tls.Certificate {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: uri}, URIs: []*url.URL{identity},
		NotBefore: from, NotAfter: until, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	if usage == x509.ExtKeyUsageServerAuth {
		leaf.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, public, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}
}

func proxyPeer(t *testing.T, uri string, usage x509.ExtKeyUsage, from, until time.Time) *tls.ConnectionState {
	t.Helper()
	leaf := proxyCertificate(t, uri, usage, from, until).Leaf
	return &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains: [][]*x509.Certificate{{leaf}}}
}

func verifiedProxyPeer(t *testing.T, uri string) *tls.ConnectionState {
	t.Helper()
	now := time.Now()
	return proxyPeer(t, uri, x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(time.Hour))
}

func serveProxyClient(t *testing.T, serverURI string, api tls.Certificate, handler http.HandlerFunc) (string, *x509.CertPool) {
	t.Helper()
	now := time.Now()
	serverCert := proxyCertificate(t, serverURI, x509.ExtKeyUsageServerAuth, now.Add(-time.Hour), now.Add(time.Hour))
	trustedAPI := x509.NewCertPool()
	trustedAPI.AddCert(api.Leaf)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: trustedAPI}
	server.StartTLS()
	t.Cleanup(server.Close)
	trustedProxy := x509.NewCertPool()
	trustedProxy.AddCert(serverCert.Leaf)
	return server.URL, trustedProxy
}

func relayFixtureProof(t *testing.T, f *proxyFixture) (context.Context, string) {
	t.Helper()
	q := f.claims.Query
	query := url.Values{"metric": {q.Metric}, "start": {strconv.FormatInt(q.Start, 10)},
		"end": {strconv.FormatInt(q.End, 10)}, "step": {strconv.FormatInt(q.Step, 10)}}.Encode()
	digest := sha256.Sum256([]byte(query))
	f.claims.QueryDigest = hex.EncodeToString(digest[:])
	proof := signMetricsProof(t, f.private, f.claims)
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, f.trust.Origin+f.claims.Path+"?"+query, nil)
	r.Header.Set(metricsgrant.Header, proof)
	r.TLS = verifiedProxyPeer(t, metricsgrant.GatewayCaller)
	ctx, ok := metricsgrant.Relay(r.Context(), r, access.Actor{SubjectID: f.claims.Subject, ClientID: f.claims.ClientID,
		AccountID: f.claims.ActorAccount, Level: f.claims.Level, ExpiresAt: f.claims.ExpiresAt().Add(time.Minute), DirectAudience: f.trust.Origin}, q)
	if !ok {
		t.Fatal("fixture proof was not relayed")
	}
	return ctx, proof
}

func TestMetricsProxyClientSendsProofOnlyAndChecksResponseBinding(t *testing.T) {
	f := newProxyFixture(t)
	ctx, proof := relayFixtureProof(t, &f)
	request, err := json.Marshal(map[string]string{"proof": proof})
	if err != nil {
		t.Fatal(err)
	}
	step := f.claims.Query.Start + f.claims.Query.Step
	row := `{"timestamp":` + strconv.FormatInt(step, 10) + `,"value":1.5}`
	prefix := `{"request_id":"` + f.claims.RequestID + `",`
	resultPrefix := prefix + `"coverage":[{"start":` + strconv.FormatInt(f.claims.Query.Start, 10) + `,"end":` + strconv.FormatInt(step, 10) + `}],"samples":`
	type reply struct {
		body, mime string
		status     int
	}
	var active atomic.Pointer[reply]
	var calls atomic.Int32
	now := time.Now()
	api := proxyCertificate(t, metricsgrant.APICaller, x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(time.Hour))
	origin, roots := serveProxyClient(t, metricsgrant.ProxyIdentity, api, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		raw, err := io.ReadAll(r.Body)
		if err != nil || string(raw) != string(request) || r.Method != http.MethodPost || r.URL.Path != Path || r.URL.RawQuery != "" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("AccountID") != "" || r.Header.Get("ProjectID") != "" ||
			r.Header.Get(metricsgrant.Header) != "" || r.TLS.Version != tls.VersionTLS13 || !r.TLS.PeerCertificates[0].Equal(api.Leaf) {
			t.Errorf("unexpected private HTTP request: method=%s path=%s, body matches=%v", r.Method, r.URL.Path, string(raw) == string(request))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		next := active.Load()
		w.Header().Set("Content-Type", next.mime)
		w.WriteHeader(next.status)
		_, _ = io.WriteString(w, next.body)
	})
	client, err := NewClient(f.trust, origin, api, roots)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"wrong request ID": strings.Replace(resultPrefix, f.claims.RequestID, "BBCDEFGHIJKLMNOPQRSTUVWXYZ", 1) + `[` + row + `]}`,
		"missing coverage": prefix + `"samples":[]}`,
		"invalid coverage": prefix + `"coverage":[],"samples":[]}`,
		"uncovered sample": resultPrefix + `[{"timestamp":` + strconv.FormatInt(step+f.claims.Query.Step, 10) + `,"value":1}]}`,
		"missing samples":  `{"request_id":"` + f.claims.RequestID + `"}`,
		"null samples":     resultPrefix + `null}`,
		"extra member":     resultPrefix + `[],"tenant":17}`,
		"duplicate member": resultPrefix + `[],"samples":[]}`,
		"trailing bytes":   resultPrefix + `[]} `,
		"duplicate row":    resultPrefix + `[` + row + `,` + row + `]}`,
		"left edge":        resultPrefix + `[{"timestamp":` + strconv.FormatInt(f.claims.Query.Start, 10) + `,"value":1}]}`,
		"off grid":         resultPrefix + `[{"timestamp":` + strconv.FormatInt(step+1, 10) + `,"value":1}]}`,
		"negative":         resultPrefix + `[{"timestamp":` + strconv.FormatInt(step, 10) + `,"value":-1}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			active.Store(&reply{body: body, mime: "application/json", status: http.StatusOK})
			before := calls.Load()
			if got, err := client.Read(ctx, f.address, f.claims.Query); got != nil || err != appmetrics.ErrUnavailable || calls.Load() != before+1 {
				t.Fatalf("invalid reply accepted or never checked: samples=%v error=%v calls=%d", got, err, calls.Load()-before)
			}
		})
	}
	for name, response := range map[string]reply{
		"valid status required": {body: resultPrefix + `[]}`, mime: "application/json", status: http.StatusServiceUnavailable},
		"JSON content type":     {body: resultPrefix + `[]}`, mime: "text/plain", status: http.StatusOK},
		"bounded response":      {body: strings.Repeat("x", 129*1024), mime: "application/json", status: http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			active.Store(&response)
			before := calls.Load()
			if got, err := client.Read(ctx, f.address, f.claims.Query); got != nil || err != appmetrics.ErrUnavailable || calls.Load() != before+1 {
				t.Fatalf("unexpected HTTP reply accepted or never checked: samples=%v error=%v calls=%d", got, err, calls.Load()-before)
			}
		})
	}
	for _, tc := range []struct {
		body string
		want []appmetrics.Sample
	}{
		{resultPrefix + `[]}`, []appmetrics.Sample{}},
		{resultPrefix + `[` + row + `]}`, []appmetrics.Sample{{Timestamp: step, Value: 1.5}}},
	} {
		active.Store(&reply{body: tc.body, mime: "application/json", status: http.StatusOK})
		if got, err := client.Read(ctx, f.address, f.claims.Query); err != nil || got == nil || !slices.Equal(got, tc.want) {
			t.Fatalf("samples=%v error=%v, want %v", got, err, tc.want)
		}
	}
	before := calls.Load()
	wrongScope, wrongQuery := f.address, f.claims.Query
	wrongScope.AccountID = f.claims.ActorAccount
	wrongQuery.Step += 15
	for _, tc := range []struct {
		ctx   context.Context
		owner bool
		query appmetrics.Query
	}{
		{t.Context(), true, f.claims.Query},
		{ctx, false, f.claims.Query},
		{ctx, true, wrongQuery},
	} {
		address := f.address
		if !tc.owner {
			address = wrongScope
		}
		if got, err := client.Read(tc.ctx, address, tc.query); got != nil || err != appmetrics.ErrUnavailable || calls.Load() != before {
			t.Fatalf("unmatched relay attempted HTTP: samples=%v error=%v backend calls=%d", got, err, calls.Load()-before)
		}
	}
}

func TestMetricsProxyClientRejectsWrongComponentIdentities(t *testing.T) {
	f := newProxyFixture(t)
	ctx, _ := relayFixtureProof(t, &f)
	now := time.Now()
	api := proxyCertificate(t, metricsgrant.APICaller, x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(time.Hour))
	wrongClient := proxyCertificate(t, metricsgrant.GatewayCaller, x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(time.Hour))
	var calls atomic.Int32
	origin, roots := serveProxyClient(t, metricsgrant.APIIdentity, api, func(http.ResponseWriter, *http.Request) { calls.Add(1) })
	if _, err := NewClient(f.trust, origin, wrongClient, roots); err == nil {
		t.Fatal("accepted the Gateway client identity")
	}
	client, err := NewClient(f.trust, origin, api, roots)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := client.Read(ctx, f.address, f.claims.Query); got != nil || err != appmetrics.ErrUnavailable || calls.Load() != 0 {
		t.Fatalf("accepted a peer trusted by CA and address with the wrong service URI: samples=%v error=%v calls=%d", got, err, calls.Load())
	}
}
