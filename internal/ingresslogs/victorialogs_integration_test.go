// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ingresslogs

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
	"errors"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	registry "github.com/PRO-Robotech/iori/internal/observationregistry/contract"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestNativeVictoriaLogsTenantIsolationOverTLS(t *testing.T) {
	executable := os.Getenv("IORI_TEST_VICTORIALOGS")
	if executable == "" {
		t.Skip("set IORI_TEST_VICTORIALOGS to a local VictoriaLogs executable")
	}
	if !filepath.IsAbs(executable) {
		t.Fatal("VictoriaLogs test executable must be an absolute path")
	}
	installed, err := url.Parse(observabilityhttp.VictoriaLogsURL)
	if err != nil {
		t.Fatal(err)
	}
	ip := [4]byte{127, 0, 0, 247}
	loopback := net.JoinHostPort(net.IP(ip[:]).String(), installed.Port())
	resolveVictoriaToLoopback(t, installed.Hostname(), ip)
	resolved, err := net.DefaultResolver.LookupIP(t.Context(), "ip", installed.Hostname())
	if err != nil || len(resolved) != 1 || !resolved[0].Equal(net.IP(ip[:])) {
		t.Fatalf("fixture DNS did not resolve exclusively to loopback: %v, %v", resolved, err)
	}
	roots, certFile, keyFile := victoriaLogsTestTLS(t, installed.Hostname(), ip)
	backend := startVictoriaLogsTestServer(t, executable, loopback, certFile, keyFile, roots)

	const cluster = "iori-kind"
	first := scope
	neighbor := first
	neighbor.ApplicationID, neighbor.EnvironmentID = "iap-00000000000000005", "ien-00000000000000006"
	otherEnvironment := first
	otherEnvironment.EnvironmentID = "ien-00000000000000007"
	tenants := map[store.Address]registry.Tenant{
		first:    {AccountID: 41, ProjectID: 77},
		neighbor: {AccountID: 41, ProjectID: 78},
	}
	query := sampleQuery()
	at := time.Unix(query.Start+10, 0).UTC()
	rows := func(address store.Address, site string, status int, message string) []map[string]any {
		return []map[string]any{
			victoriaLogRow(address, site, dataset, at, map[string]any{
				"method": "GET", "status": status, "duration_ms": 31, "bytes_received": 12, "bytes_sent": 128,
				"message": "synthetic ingress payload", "cookie": "synthetic private field",
			}),
			victoriaLogRow(address, site, string(ApplicationLogs), at, map[string]any{
				"pod_name": "web-abc", "container": "app", "stream": "stdout", "message": message,
			}),
		}
	}
	primaryRows := rows(first, cluster, 201, "first workload")
	primaryRows = append(primaryRows, rows(first, "another-cluster", 505, "wrong cluster")...)
	primaryRows = append(primaryRows, rows(otherEnvironment, cluster, 409, "wrong environment")...)
	neighborRows := rows(neighbor, cluster, 502, "neighbor workload")
	// Both tenants contain rows with exactly the first address's stream labels.
	// The expected read therefore depends on Victoria's tenant headers.
	neighborRows = append(neighborRows, rows(first, cluster, 418, "wrong tenant")...)

	ownership, _, databaseRow := databaseLogFixture(query)
	ownership.ClusterID = cluster
	databaseRow["cluster_id"] = cluster
	databaseRow["timestamp"] = ownership.Since.Format(time.RFC3339Nano)
	databaseRow["message"] = "synthetic SQL that must stay out of the response"
	delete(databaseRow, "_time")
	delete(databaseRow, "_msg")
	delete(databaseRow, "_stream")
	oldDatabase := maps.Clone(databaseRow)
	oldDatabase["cnpg_database_uid"], oldDatabase["sqlstate"] = "00000000-0000-4000-8000-000000000010", "22012"
	beforeLifetime := maps.Clone(databaseRow)
	beforeLifetime["timestamp"], beforeLifetime["sqlstate"] = ownership.Since.Add(-time.Nanosecond).Format(time.RFC3339Nano), "22012"
	atEnd := maps.Clone(databaseRow)
	atEnd["timestamp"], atEnd["sqlstate"] = time.Unix(query.End, 0).UTC().Format(time.RFC3339Nano), "22012"
	otherTenantDB := maps.Clone(databaseRow)
	otherTenantDB["sqlstate"] = "22012"
	seedVictoriaLogs(t, backend, loopback, tenants[first], append(primaryRows, databaseRow, oldDatabase, beforeLifetime, atEnd))
	seedVictoriaLogs(t, backend, loopback, tenants[neighbor], append(neighborRows, otherTenantDB))

	// Only the tenant resolver and the scoped proof supplied to ReadDatabase
	// are fixtures. Query and projection run against native Victoria over HTTPS.
	allowed := first
	var resolverErr error
	resolve := func(_ context.Context, address store.Address) (registry.Tenant, bool, error) {
		tenant, exists := tenants[address]
		return tenant, exists && address == allowed, resolverErr
	}
	var tlsLoads atomic.Int64
	loadTLS := func() (*tls.Config, error) {
		tlsLoads.Add(1)
		return &tls.Config{RootCAs: roots}, nil
	}
	ingress, err := NewVictoriaLogs(cluster, loadTLS, resolve, false)
	if err != nil {
		t.Fatal(err)
	}
	workload, err := NewVictoriaLogs(cluster, loadTLS, resolve, true)
	if err != nil {
		t.Fatal(err)
	}
	readIngress := func(address store.Address) ([]Event, error) {
		return ingress.Read(t.Context(), address, query)
	}
	readWorkload := func(address store.Address) ([]WorkloadEvent, error) {
		return workload.ReadWorkload(t.Context(), address, ApplicationLogs, "", query)
	}
	assertLogs := func(t *testing.T, address store.Address, status int64, message string) {
		t.Helper()
		awaitVictoriaLogs(t, func() ([]Event, error) { return readIngress(address) },
			Event{Timestamp: at, Method: "GET", Status: status, DurationMS: 31, BytesReceived: 12, BytesSent: 128})
		awaitVictoriaLogs(t, func() ([]WorkloadEvent, error) { return readWorkload(address) },
			WorkloadEvent{Timestamp: at, PodName: "web-abc", Container: "app", Stream: "stdout", Message: message})
	}

	t.Run("read only the first tenant and stream", func(t *testing.T) {
		assertLogs(t, first, 201, "first workload")
	})
	t.Run("deny neighboring and revoked scope before TLS", func(t *testing.T) {
		before := tlsLoads.Load()
		assertNoLogs := func(address store.Address, wantErr error) {
			t.Helper()
			if events, err := readIngress(address); len(events) != 0 || !errors.Is(err, wantErr) {
				t.Fatalf("ingress denial produced %d events and %v, want %v", len(events), err, wantErr)
			}
			if events, err := readWorkload(address); len(events) != 0 || !errors.Is(err, wantErr) {
				t.Fatalf("workload denial produced %d events and %v, want %v", len(events), err, wantErr)
			}
		}
		assertNoLogs(neighbor, nil)
		allowed = store.Address{}
		assertNoLogs(first, nil)
		resolverErr = errors.New("fixture tenant resolver unavailable")
		assertNoLogs(first, ErrUnavailable)
		resolverErr = nil
		if got := tlsLoads.Load(); got != before {
			t.Fatalf("denied reads attempted TLS access: got %d TLS loads, want %d", got, before)
		}
	})
	t.Run("repeat on the same clients after access returns", func(t *testing.T) {
		allowed = neighbor
		assertLogs(t, neighbor, 502, "neighbor workload")
		allowed = first
		assertLogs(t, first, 201, "first workload")
	})
	t.Run("keep only the current database lifetime and diagnostic code", func(t *testing.T) {
		allowed = first
		awaitVictoriaLogs(t, func() ([]WorkloadEvent, error) {
			current := ownership
			current.ObservedAt = time.Now().UTC()
			current.FreshUntil = current.ObservedAt.Add(5 * time.Second)
			return workload.ReadDatabase(t.Context(), first, "primary", current, query)
		}, WorkloadEvent{
			Timestamp: ownership.Since, PodName: ownership.PodName, Container: "postgres",
			Stream: "stdout", Message: "ERROR 23505 unique constraint violation",
		})
	})
}

func victoriaLogRow(address store.Address, cluster, source string, at time.Time, fields map[string]any) map[string]any {
	row := map[string]any{
		"timestamp": at.Format(time.RFC3339Nano), "source": source, "cluster_id": cluster,
		"account_id": address.AccountID, "project_id": address.ProjectID, "application_id": address.ApplicationID,
		"environment_id": address.EnvironmentID,
	}
	maps.Copy(row, fields)
	return row
}

func awaitVictoriaLogs[T comparable](t *testing.T, read func() ([]T, error), want T) {
	t.Helper()
	for deadline := time.Now().Add(8 * time.Second); ; {
		got, err := read()
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 || !time.Now().Before(deadline) {
			if !slices.Equal(got, []T{want}) {
				t.Fatalf("projected events %+v, want exactly %+v", got, want)
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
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
