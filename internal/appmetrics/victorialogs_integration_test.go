// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package appmetrics

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	registry "github.com/PRO-Robotech/iori/internal/observationregistry/contract"
	"github.com/PRO-Robotech/iori/internal/store"
)

var victoriaNeighborScopes = []struct {
	scope   store.Address
	cluster string
	source  string
}{
	{address, "other-site", "envoy_access"},
	{address, "iori-kind", "iori_app"},
	{store.Address{AccountID: "foreign", ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID}, "iori-kind", "envoy_access"},
	{store.Address{AccountID: address.AccountID, ProjectID: "foreign", ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID}, "iori-kind", "envoy_access"},
	{store.Address{AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: "iap-00000000000000005", EnvironmentID: address.EnvironmentID}, "iori-kind", "envoy_access"},
	{store.Address{AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: "ien-00000000000000005"}, "iori-kind", "envoy_access"},
}

func TestNativeVictoriaLogsRatesOverTLS(t *testing.T) {
	executable := os.Getenv("IORI_TEST_VICTORIALOGS")
	if executable == "" {
		t.Skip("set IORI_TEST_VICTORIALOGS to a local VictoriaLogs executable")
	}
	if !filepath.IsAbs(executable) {
		t.Fatal("VictoriaLogs test executable must be an absolute path")
	}
	installed, err := url.Parse(observabilityhttp.VictoriaStatsURL)
	if err != nil {
		t.Fatal(err)
	}
	ip := [4]byte{127, 0, 0, 246}
	loopback := net.JoinHostPort(net.IP(ip[:]).String(), installed.Port())
	resolveVictoriaToLoopback(t, installed.Hostname(), ip)
	resolved, err := net.DefaultResolver.LookupIP(t.Context(), "ip", installed.Hostname())
	if err != nil || len(resolved) != 1 || !resolved[0].Equal(net.IP(ip[:])) {
		t.Fatalf("fixture DNS did not resolve exclusively to loopback: %v, %v", resolved, err)
	}
	roots, caFile, keyFile := victoriaLogsTestTLS(t, installed.Hostname(), ip)
	backend := startVictoriaLogsTestServer(t, executable, loopback, caFile, keyFile, roots)
	query := victoriaQuery(RequestRate)
	query.End = query.Start + 127
	ctx := t.Context()

	tenant := registry.Tenant{AccountID: 41, ProjectID: 77}
	rows := make([]map[string]any, 0, 12)
	for _, entry := range []struct{ offset, status int }{{-1, 500}, {0, 200}, {1, 500}, {13, 201}, {31, 200}, {92, 599}, {120, 501}, {125, 502}} {
		rows = append(rows, ingressTestRow(address, "iori-kind", "envoy_access", query.Start+int64(entry.offset), entry.status))
	}
	for _, unrelated := range victoriaNeighborScopes {
		rows = append(rows, ingressTestRow(unrelated.scope, unrelated.cluster, unrelated.source, query.Start+17, 503))
	}
	seedVictoriaLogs(t, backend, loopback, tenant, rows)
	seedVictoriaLogs(t, backend, loopback, registry.Tenant{AccountID: tenant.AccountID, ProjectID: 78},
		[]map[string]any{ingressTestRow(address, "iori-kind", "envoy_access", query.Start+17, 503)})

	client, err := NewVictoriaLogs(observabilityhttp.VictoriaStatsURL, "iori-kind", func() (*tls.Config, error) {
		return &tls.Config{RootCAs: roots}, nil
	}, func(_ context.Context, got store.Address) (registry.Tenant, bool, error) {
		return tenant, got == address, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var rates []Sample
	for deadline := time.Now().Add(8 * time.Second); ; {
		rates, err = client.Read(ctx, address, query)
		if err != nil {
			t.Fatal(err)
		}
		if len(rates) > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if want := []Sample{{Timestamp: query.Start + 30, Value: 0.1}, {Timestamp: query.Start + 60, Value: 1.0 / 30}, {Timestamp: query.Start + 120, Value: 1.0 / 30}}; !slices.Equal(rates, want) {
		t.Fatalf("request rates %v, want %v", rates, want)
	}
	query.Metric = HTTP5xxRate
	if rates, err := client.Read(ctx, address, query); err != nil || !slices.Equal(rates,
		[]Sample{{Timestamp: query.Start + 30, Value: 1.0 / 30}, {Timestamp: query.Start + 60, Value: 0}, {Timestamp: query.Start + 120, Value: 1.0 / 30}}) {
		t.Fatalf("5xx rates %v, error %v", rates, err)
	}
	t.Run("confirmed route windows", func(t *testing.T) {
		testNativeVictoriaLogsBoundRates(t, backend, loopback, installed, roots, caFile, keyFile, client, query)
	})
}

func testNativeVictoriaLogsBoundRates(t *testing.T, backend *http.Client, loopback string, installed *url.URL, roots *x509.CertPool, certFile, keyFile string, legacy *Client, query Query) {
	t.Helper()
	started := time.Unix(query.Start, 0).UTC()
	oldDigest, newDigest, otherComponent := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	tenant := registry.Tenant{AccountID: 51, ProjectID: 81}
	windows := []RouteWindow{
		{otherComponent, query.Start + 94, query.Start + 125},
		{oldDigest, query.Start + 70, query.Start + 80},
		{oldDigest, query.Start + 15, query.Start + 20},
		{newDigest, query.Start + 10, query.Start + 63},
		{oldDigest, query.Start, query.Start + 15},
	}
	for i := len(windows); i < maxRouteWindows; i++ {
		windows = append(windows, RouteWindow{fmt.Sprintf("%064x", i), query.Start, query.Start + 1})
	}
	boundRow := func(scope store.Address, cluster, source, digest string, offset time.Duration, status int) map[string]any {
		timestamp := started.Add(offset)
		row := ingressTestRow(scope, cluster, source, timestamp.Unix(), status)
		row["timestamp"] = timestamp.Format(time.RFC3339Nano)
		if digest != "" {
			row["route_binding"] = digest
		}
		return row
	}
	var rows []map[string]any
	for _, entry := range []struct {
		digest string
		offset time.Duration
		status int
	}{
		{oldDigest, -time.Nanosecond, 500}, {oldDigest, 0, 200},
		{oldDigest, 15*time.Second - time.Nanosecond, 500}, {oldDigest, 15 * time.Second, 500},
		{oldDigest, 19 * time.Second, 200}, {oldDigest, 20 * time.Second, 500},
		{oldDigest, 35 * time.Second, 500}, {oldDigest, 69 * time.Second, 500},
		{oldDigest, 70 * time.Second, 200}, {oldDigest, 80*time.Second - time.Nanosecond, 500},
		{oldDigest, 80 * time.Second, 500},
		{newDigest, 10*time.Second - time.Nanosecond, 500}, {newDigest, 10 * time.Second, 200},
		{newDigest, 16 * time.Second, 599}, {newDigest, 30 * time.Second, 201},
		{newDigest, 55 * time.Second, 200}, {newDigest, 63*time.Second - time.Nanosecond, 502},
		{newDigest, 63 * time.Second, 500},
		{otherComponent, 94*time.Second - time.Nanosecond, 500}, {otherComponent, 94 * time.Second, 503},
		{otherComponent, 120*time.Second - time.Nanosecond, 200}, {otherComponent, 120 * time.Second, 500},
		{otherComponent, 125 * time.Second, 500},
		{"", time.Second, 500}, {strings.Repeat("d", 64), time.Second, 500},
		{"sha256:" + oldDigest, time.Second, 500}, {strings.ToUpper(oldDigest), time.Second, 500},
	} {
		rows = append(rows, boundRow(address, "iori-kind", "envoy_access", entry.digest, entry.offset, entry.status))
	}
	for _, unrelated := range victoriaNeighborScopes {
		// The second OR arm must retain every scope constraint too.
		rows = append(rows, boundRow(unrelated.scope, unrelated.cluster, unrelated.source, newDigest, 11*time.Second, 503))
	}
	seedVictoriaLogs(t, backend, loopback, tenant, rows)
	for _, otherTenant := range []registry.Tenant{
		{AccountID: tenant.AccountID, ProjectID: tenant.ProjectID + 1},
		{AccountID: tenant.AccountID + 1, ProjectID: tenant.ProjectID},
		{},
	} {
		seedVictoriaLogs(t, backend, loopback, otherTenant, []map[string]any{
			boundRow(address, "iori-kind", "envoy_access", newDigest, 11*time.Second, 503),
		})
	}
	clientTLS, clientRoots := victoriaStatsProxyTestCredentials(t, observabilityhttp.VictoriaStatsProxyClientURI, roots)
	var activeCredentials atomic.Pointer[tls.Config]
	activeCredentials.Store(clientTLS)
	bound, err := NewBoundVictoriaLogs("iori-kind", func() (*tls.Config, error) { return activeCredentials.Load(), nil })
	if err != nil {
		t.Fatal(err)
	}
	query.Metric = RequestRate
	if got, err := bound.ReadBound(t.Context(), address, query, tenant, windows); got != nil || err != ErrUnavailable {
		t.Fatalf("accepted server-only TLS for bound statistics: %v, %v", got, err)
	}
	if got, err := legacy.ReadBound(t.Context(), address, query, tenant, windows); got != nil || err != ErrUnavailable {
		t.Fatalf("accepted legacy backend for bound statistics: %v, %v", got, err)
	}
	upstream := &url.URL{Scheme: "https", Host: loopback}
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	// Both packages must keep the production port. The ingresslogs fixture
	// binds 127.0.0.247 on that port during parallel go test runs.
	proxyIP := [4]byte{127, 0, 0, 245}
	startVictoriaLogsTestMTLS(t, backend.Transport, upstream, installed, proxyIP, certificate, clientRoots, &requests)
	resolveVictoriaToLoopback(t, installed.Hostname(), proxyIP)
	if got, err := legacy.Read(t.Context(), address, query); got != nil || err != ErrUnavailable || requests.Load() != 0 {
		t.Fatalf("accepted legacy TLS at mTLS ingress: %v, %v", got, err)
	}
	if got, err := bound.Read(t.Context(), address, query); got != nil || err != ErrUnavailable || requests.Load() != 0 {
		t.Fatalf("accepted unbound query through the Proxy transport: %v, %v", got, err)
	}
	var rates []Sample
	for deadline := time.Now().Add(8 * time.Second); ; {
		rates, err = bound.ReadBound(t.Context(), address, query, tenant, windows)
		if err != nil {
			t.Fatal(err)
		}
		if len(rates) > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if want := []Sample{
		{Timestamp: query.Start + 30, Value: 6.0 / 30}, {Timestamp: query.Start + 60, Value: 2.0 / 30},
		{Timestamp: query.Start + 90, Value: 3.0 / 30}, {Timestamp: query.Start + 120, Value: 2.0 / 30},
	}; !slices.Equal(rates, want) {
		t.Fatalf("bound request rates %v, want %v", rates, want)
	}
	query.Metric = HTTP5xxRate
	before := requests.Load()
	if rates, err := bound.ReadBound(t.Context(), address, query, tenant, windows); err != nil || !slices.Equal(rates, []Sample{
		{Timestamp: query.Start + 30, Value: 3.0 / 30}, {Timestamp: query.Start + 60, Value: 0},
		{Timestamp: query.Start + 90, Value: 2.0 / 30}, {Timestamp: query.Start + 120, Value: 1.0 / 30},
	}) {
		t.Fatalf("bound 5xx rates %v, error %v", rates, err)
	}
	if sent := requests.Load() - before; sent != 1 {
		t.Fatalf("sent %d VictoriaLogs queries for one bound read", sent)
	}
	before = requests.Load()
	for _, uri := range []string{
		observabilityhttp.VictoriaStatsProxyClientURI,
		"spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy",
	} {
		rotated, _ := victoriaStatsProxyTestCredentials(t, uri, roots)
		activeCredentials.Store(rotated)
		if got, err := bound.ReadBound(t.Context(), address, query, tenant, windows); got != nil || err != ErrUnavailable || requests.Load() != before {
			t.Fatalf("read accepted a replacement outside the trusted Proxy identity: %v, %v", got, err)
		}
	}
	activeCredentials.Store(clientTLS)
	if got, err := bound.ReadBound(t.Context(), address, query, tenant, windows); len(got) != 4 || err != nil || requests.Load() != before+1 {
		t.Fatalf("read did not recover with the trusted Proxy identity: %v, %v", got, err)
	}
}

func startVictoriaLogsTestMTLS(t *testing.T, transport http.RoundTripper, upstream, installed *url.URL, ip [4]byte,
	certificate tls.Certificate, clientRoots *x509.CertPool, requests *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort(net.IP(ip[:]).String(), installed.Port()))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	proxy.Transport = transport
	server := &httptest.Server{Listener: listener, TLS: &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots,
	}, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.VerifiedChains) != 1 || len(r.TLS.PeerCertificates[0].URIs) != 1 ||
			r.TLS.PeerCertificates[0].URIs[0].String() != observabilityhttp.VictoriaStatsProxyClientURI ||
			r.Method != http.MethodPost || r.URL.Path != installed.Path {
			http.Error(w, "unexpected Proxy query", http.StatusForbidden)
			return
		}
		requests.Add(1)
		proxy.ServeHTTP(w, r)
	})}}
	server.StartTLS()
	t.Cleanup(server.Close)
}

func victoriaStatsProxyTestCredentials(t *testing.T, uri string, serverRoots *x509.CertPool) (*tls.Config, *x509.CertPool) {
	t.Helper()
	id, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), URIs: []*url.URL{id},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, public, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(parsed)
	return &tls.Config{RootCAs: serverRoots, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, clientRoots
}

func ingressTestRow(scope store.Address, cluster, source string, timestamp int64, status int) map[string]any {
	return map[string]any{
		"timestamp": time.Unix(timestamp, 0).UTC().Format(time.RFC3339), "source": source, "cluster_id": cluster,
		"account_id": scope.AccountID, "project_id": scope.ProjectID, "application_id": scope.ApplicationID,
		"environment_id": scope.EnvironmentID, "status": status, "message": "synthetic ingress request",
	}
}

func seedVictoriaLogs(t *testing.T, backend *http.Client, address string, tenant registry.Tenant, rows []map[string]any) {
	t.Helper()
	var body bytes.Buffer
	for _, row := range rows {
		if err := json.NewEncoder(&body).Encode(row); err != nil {
			t.Fatal(err)
		}
	}
	path := "/insert/jsonline?_time_field=timestamp&_msg_field=message&_stream_fields=cluster_id,account_id,project_id,application_id,environment_id,source"
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+address+path, &body)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-ndjson")
	request.Header.Set("AccountID", strconv.FormatUint(uint64(tenant.AccountID), 10))
	request.Header.Set("ProjectID", strconv.FormatUint(uint64(tenant.ProjectID), 10))
	response, err := backend.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusNoContent {
		t.Fatalf("fixture ingestion returned %d", response.StatusCode)
	}
}

func victoriaLogsTestTLS(t *testing.T, dns string, ip [4]byte) (*x509.CertPool, string, string) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{dns}, IPAddresses: []net.IP{net.IP(ip[:])},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return roots, certFile, keyFile
}

func startVictoriaLogsTestServer(t *testing.T, binary, address, certFile, keyFile string, roots *x509.CertPool) *http.Client {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "victoria.log")
	log, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	cmd := exec.Command(binary, "-httpListenAddr="+address, "-tls=true", "-tlsCertFile="+certFile,
		"-tlsKeyFile="+keyFile, "-storageDataPath="+filepath.Join(dir, "storage"))
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	backend := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}, Timeout: time.Second}
	t.Cleanup(backend.CloseIdleConnections)
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); {
		resp, err := backend.Get("https://" + address + "/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return backend
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	raw, _ := os.ReadFile(logPath)
	t.Fatalf("VictoriaLogs did not start: %s", raw)
	return nil
}

// Resolve only the production name to the local fixture, inside this test
// process. The direct transport still verifies the installed TLS server name.
func resolveVictoriaToLoopback(t *testing.T, host string, ip [4]byte) {
	t.Helper()
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			var size [2]byte
			if _, err := io.ReadFull(server, size[:]); err != nil {
				return
			}
			packet := make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(server, packet); err != nil {
				return
			}
			var req dnsmessage.Message
			if err := req.Unpack(packet); err != nil || len(req.Questions) != 1 {
				return
			}
			q := req.Questions[0]
			reply := dnsmessage.Message{Header: dnsmessage.Header{ID: req.ID, Response: true, RecursionAvailable: true}, Questions: req.Questions}
			if q.Name.String() != host+"." {
				reply.RCode = dnsmessage.RCodeNameError
			} else if q.Type == dnsmessage.TypeA {
				reply.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET},
					Body: &dnsmessage.AResource{A: ip}}}
			}
			raw, err := reply.Pack()
			if err == nil {
				binary.BigEndian.PutUint16(size[:], uint16(len(raw)))
				_, _ = server.Write(append(size[:], raw...))
			}
		}()
		return client, nil
	}}
	t.Cleanup(func() { net.DefaultResolver = previous })
}
