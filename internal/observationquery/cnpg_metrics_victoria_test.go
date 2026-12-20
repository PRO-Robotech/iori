// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationquery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics"
	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
)

// Use the Linux amd64 artifact from the pinned VMSingle image. A fresh
// loopback database is owned by this test and cannot reach a deployed store.
func startTestVictoria(t *testing.T) (string, *http.Client) {
	t.Helper()
	binary := os.Getenv("IORI_TEST_VICTORIAMETRICS_1_158_0")
	if binary == "" {
		t.Skip("requires the pinned VictoriaMetrics 1.158.0 binary")
	}
	file, err := os.ReadFile(binary)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(file)) != "ce94a6dd962f074e037342f986e47e9ec27d5e2062f989007efe4098cf8953f3" {
		t.Fatal("unexpected VictoriaMetrics artifact")
	}
	sock, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := sock.Addr().String()
	if err := sock.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), binary, "-httpListenAddr="+address, "-storageDataPath=store",
		"-storage.minFreeDiskSpaceBytes=50MB", "-memory.allowedBytes=160MiB", "-search.latencyOffset=0s", "-retentionPeriod=7d")
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"GOMAXPROCS=2", "HOME=" + cmd.Dir}
	var diagnostic bytes.Buffer
	cmd.Stderr = &diagnostic
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(diagnostic.String())
		}
	})
	client := &http.Client{Transport: backendTransport(), Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(client.CloseIdleConnections)
	for until := time.Now().Add(10 * time.Second); time.Now().Before(until); time.Sleep(100 * time.Millisecond) {
		resp, err := client.Get("http://" + address + "/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return address, client
			}
		}
	}
	t.Fatal("VictoriaMetrics did not start")
	return "", nil
}

func TestPinnedVictoriaOrderedCNPGThroughPrivateMTLS(t *testing.T) {
	address, writer := startTestVictoria(t)
	now := time.Now().UTC().Truncate(time.Second)
	const cluster = "iori-0123456789abcdef01234567-pg"
	proof := contract.Ownership{ClusterID: "iori-kind", ClusterName: cluster, ClusterUID: "00000000-0000-4000-8000-000000000031",
		DatabaseUID: "00000000-0000-4000-8000-000000000032", PodName: cluster + "-1", PodUID: "00000000-0000-4000-8000-000000000033",
		Since: now.Add(-time.Minute).Add(time.Microsecond)}
	labels := fmt.Sprintf(`cluster_id="%s",cnpg_cluster="%s",cnpg_cluster_uid="%s",namespace="prt-cnpg",pod="%s",pod_uid="%s",container="postgres",cnpg_role="primary",datname="application"`,
		proof.ClusterID, cluster, proof.ClusterUID, proof.PodName, proof.PodUID)
	stamp := now.Add(-15*time.Second).UnixMilli() + 123
	var body strings.Builder
	for i, name := range contract.Metrics() {
		fmt.Fprintf(&body, "%s{%s} %d %d\n", name, labels, i*1024, stamp)
		fmt.Fprintf(&body, "%s{%s} 777777 %d\n", name, labels, proof.Since.UnixMilli())
		for _, other := range []string{
			strings.Replace(labels, proof.PodUID, "00000000-0000-4000-8000-000000000034", 1),
			strings.Replace(labels, proof.ClusterUID, "00000000-0000-4000-8000-000000000035", 1),
			strings.Replace(labels, `"primary"`, `"replica"`, 1),
			strings.Replace(labels, `"application"`, `"postgres"`, 1),
		} {
			fmt.Fprintf(&body, "%s{%s} 888888 %d\n", name, other, stamp)
		}
	}
	resp, err := writer.Post("http://"+address+"/api/v1/import/prometheus", "text/plain", strings.NewReader(body.String()))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("import status %d", resp.StatusCode)
	}
	upstream := backendTransport()
	upstream.DialContext = func(ctx context.Context, network, target string) (net.Conn, error) {
		if target != "vmsingle-iori-observability.prt-observability.svc:8428" {
			return nil, fmt.Errorf("unexpected target %s", target)
		}
		return new(net.Dialer).DialContext(ctx, network, address)
	}
	t.Cleanup(upstream.CloseIdleConnections)
	t.Setenv("IORI_WORKLOAD_USAGE_CLUSTER_ID", proof.ClusterID)
	material := newTLSMaterial(t)
	proxy := startQueryProxy(t, NewServer(registryReader(t), upstream, material.certFile, material.keyFile, material.caFile))
	reader, err := cnpgmetrics.NewReloading(proxy+cnpgmetrics.QueryPath, func() (*tls.Config, error) { return material.credentials(material.client), nil })
	if err != nil {
		t.Fatal(err)
	}
	q := contract.Query{Start: now.Add(-5 * time.Minute).UnixMilli(), End: now.UnixMilli()}
	for until := time.Now().Add(25 * time.Second); time.Now().Before(until); time.Sleep(300 * time.Millisecond) {
		reads := 0
		result, err := reader.Read(t.Context(), q, func(context.Context) (contract.Ownership, error) {
			reads++
			at := time.Now().UTC()
			proof.ObservedAt, proof.FreshUntil = at, at.Add(5*time.Second)
			return proof, nil
		})
		if err != nil || reads != 2 || !result.Valid(q) {
			t.Fatalf("CNPG read failed after %d observations: %v", reads, err)
		}
		if len(result.Series[0].Samples) == 0 {
			continue
		}
		for i, row := range result.Series {
			if len(row.Samples) != 1 || row.Samples[0].TimestampMillis != stamp || row.Samples[0].Value != float64(i*1024) {
				t.Fatalf("wrong ownership or range for %s: %v", row.Metric, row.Samples)
			}
		}
		return
	}
	t.Fatal("no CNPG samples reached the private mTLS query")
}
