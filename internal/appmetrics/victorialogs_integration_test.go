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
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	registry "github.com/PRO-Robotech/iori/internal/observationregistry/contract"
	"github.com/PRO-Robotech/iori/internal/store"
)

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
	for _, unrelated := range []struct {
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
	} {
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
