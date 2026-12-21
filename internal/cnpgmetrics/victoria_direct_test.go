// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cnpgmetrics

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
)

func TestDirectCNPGMetricsRequiresTheInstalledHTTPSExport(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	load := func() (*tls.Config, error) { return &tls.Config{RootCAs: roots}, nil }
	if _, err := NewDirect(observabilityhttp.VictoriaExportURL, load, "iori-kind"); err != nil {
		t.Fatalf("server-only TLS on installed route: %v", err)
	}
	for _, target := range []string{
		server.URL + ExportPath,
		observabilityhttp.VictoriaExportURL + "?match%5B%5D=up",
		strings.Replace(observabilityhttp.VictoriaExportURL, ExportPath, "/prefix"+ExportPath, 1),
		strings.Replace(observabilityhttp.VictoriaExportURL, ExportPath, "/api/v1/query", 1),
	} {
		if _, err := NewDirect(target, load, "iori-kind"); err == nil {
			t.Fatalf("accepted another target %q", target)
		}
	}
	if _, err := NewDirect(observabilityhttp.VictoriaExportURL, load, ""); err == nil {
		t.Fatal("accepted an empty cluster identity")
	}
}

func TestDirectCNPGMetricsOnNativeVictoriaTLS(t *testing.T) {
	address := os.Getenv("IORI_TEST_DIRECT_VICTORIA_ADDR")
	if address == "" {
		t.Skip("requires the pinned VictoriaMetrics loopback HTTPS fixture")
	}
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil || endpoint.Addr().String() != "127.0.0.1" || endpoint.Port() == 0 {
		t.Fatal("expected a loopback VictoriaMetrics fixture")
	}
	ca, err := os.ReadFile(os.Getenv("IORI_TEST_DIRECT_VICTORIA_CA"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		t.Fatal("missing fixture CA")
	}
	pair, err := tls.LoadX509KeyPair(os.Getenv("IORI_TEST_DIRECT_VICTORIA_CLIENT_CERT"), os.Getenv("IORI_TEST_DIRECT_VICTORIA_CLIENT_KEY"))
	if err != nil {
		t.Fatal("missing fixture service identity")
	}
	load := func() (*tls.Config, error) {
		return &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{pair}}, nil
	}
	writes := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
	t.Cleanup(writes.CloseIdleConnections)
	writer := &http.Client{Transport: writes, Timeout: 2 * time.Second}
	origin := "https://" + address
	now := time.Now().UTC().Truncate(time.Millisecond)
	const clusterName = "iori-0123456789abcdef01234567-pg"
	proof := Ownership{ClusterID: "iori-kind", ClusterName: clusterName, ClusterUID: "00000000-0000-4000-8000-000000000031",
		DatabaseUID: "00000000-0000-4000-8000-000000000032", PodName: clusterName + "-1", PodUID: "00000000-0000-4000-8000-000000000033",
		Since: now.Add(-time.Minute).Add(time.Microsecond)}
	labels := fmt.Sprintf(`cluster_id=%q,cnpg_cluster=%q,cnpg_cluster_uid=%q,namespace="prt-cnpg",pod=%q,pod_uid=%q,container="postgres",cnpg_role="primary",datname="application"`,
		proof.ClusterID, proof.ClusterName, proof.ClusterUID, proof.PodName, proof.PodUID)
	stamp := now.Add(-15 * time.Second).UnixMilli()
	var body strings.Builder
	for i, name := range contract.Metrics() {
		fmt.Fprintf(&body, "%s{%s} %d %d\n", name, labels, i*1024, stamp)
		fmt.Fprintf(&body, "%s{%s} 777777 %d\n", name, labels, proof.Since.UnixMilli())
		for _, other := range []string{
			strings.Replace(labels, proof.PodUID, "00000000-0000-4000-8000-000000000034", 1),
			strings.Replace(labels, proof.ClusterUID, "00000000-0000-4000-8000-000000000035", 1),
			strings.Replace(labels, `cnpg_role="primary"`, `cnpg_role="replica"`, 1),
			strings.Replace(labels, `datname="application"`, `datname="postgres"`, 1),
		} {
			fmt.Fprintf(&body, "%s{%s} 888888 %d\n", name, other, stamp)
		}
	}
	resp, err := writer.Post(origin+"/api/v1/import/prometheus", "text/plain", strings.NewReader(body.String()))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("native fixture import: HTTP %d", resp.StatusCode)
	}
	client, err := newClient(origin+ExportPath, load, proof.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	observe := func(context.Context) (Ownership, error) {
		current := proof
		current.ObservedAt = time.Now().UTC()
		current.FreshUntil = current.ObservedAt.Add(5 * time.Second)
		return current, nil
	}
	q := Query{Start: now.Add(-5 * time.Minute).UnixMilli(), End: now.UnixMilli()}
	verified := false
	for until := time.Now().Add(15 * time.Second); time.Now().Before(until); time.Sleep(200 * time.Millisecond) {
		result, err := client.Read(t.Context(), q, observe)
		if err != nil || !result.Valid(q) {
			t.Fatalf("native CNPG read after ownership recheck: %v", err)
		}
		if len(result.Series[0].Samples) == 0 {
			continue
		}
		for i, row := range result.Series {
			if len(row.Samples) != 1 || row.Samples[0].TimestampMillis != stamp || row.Samples[0].Value != float64(i*1024) {
				t.Fatalf("wrong UID, source or time bounds for %s: %v", row.Metric, row.Samples)
			}
		}
		verified = true
		break
	}
	if !verified {
		t.Fatal("the direct export returned no owned CNPG data")
	}
	var checks int
	_, err = client.Read(t.Context(), q, func(ctx context.Context) (Ownership, error) {
		current, err := observe(ctx)
		checks++
		if checks == 2 {
			current.PodUID = "00000000-0000-4000-8000-000000000034"
		}
		return current, err
	})
	if checks != 2 || !errors.Is(err, ErrOwnership) {
		t.Fatalf("replaced primary passed the direct recheck: checks=%d, %v", checks, err)
	}
	proof.ClusterID = "other-cluster"
	if _, err := client.Read(t.Context(), q, observe); !errors.Is(err, ErrOwnership) {
		t.Fatalf("foreign installation reached the direct CNPG export: %v", err)
	}
}
