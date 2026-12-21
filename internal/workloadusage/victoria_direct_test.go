// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadusage

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
)

func TestDirectWorkloadUsageRequiresTheInstalledHTTPSExport(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	load := func() (*tls.Config, error) { return &tls.Config{RootCAs: roots}, nil }
	if _, err := NewDirect(observabilityhttp.VictoriaExportURL, load, SourceCADvisor, "iori-kind"); err != nil {
		t.Fatalf("server-only TLS on installed route: %v", err)
	}
	for _, url := range []string{
		server.URL + PromExport,
		observabilityhttp.VictoriaExportURL + "/",
		observabilityhttp.VictoriaExportURL + "?match%5B%5D=up",
		strings.Replace(observabilityhttp.VictoriaExportURL, PromExport, "/prefix"+PromExport, 1),
		strings.Replace(observabilityhttp.VictoriaExportURL, "https:", "http:", 1),
	} {
		if _, err := NewDirect(url, load, SourceCADvisor, "iori-kind"); err == nil {
			t.Fatalf("accepted another target %q", url)
		}
	}
	if _, err := NewDirect(observabilityhttp.VictoriaExportURL, load, SourceCADvisor, `bad"cluster`); err == nil {
		t.Fatal("accepted a noncanonical cluster identity")
	}
}

func TestDirectWorkloadUsageOnNativeVictoriaTLS(t *testing.T) {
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
	from, through := now.Add(-25*time.Second), now.Add(-15*time.Second)
	q := Selection{ClusterID: "iori-kind", PodUIDs: []string{uidA}, Start: from, End: through, IncludeIO: true}
	var body strings.Builder
	for i, uid := range []string{uidA, uidB} {
		root := "/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-pod" + strings.ReplaceAll(uid, "-", "_") + ".slice"
		leaf := root + "/cri-containerd-" + strings.Repeat("a", 64) + ".scope"
		labels := fmt.Sprintf(`cluster_id="iori-kind",node_name="test-node",kubelet_endpoint="127.0.0.2:10250",pod_uid="%s"`, uid)
		offset := float64(i) * 64
		for _, row := range []struct {
			name, cgroup, extra string
			first, last         float64
		}{
			{cadvisorCPU, root, "", .125, .375 + offset},
			{cadvisorMemory, root, "", 8192, 8192 + offset},
			{cadvisorStart, root, "", float64(now.Unix() - 60), float64(now.Unix() - 60)},
			{cadvisorDiskRead, root, `,device="/dev/vda"`, 40, 120 + offset},
			{cadvisorDiskWrite, root, `,device="/dev/vda"`, 320, 320 + offset},
			{cadvisorNetworkRx, leaf, `,interface="eth0"`, 100, 150 + offset},
			{cadvisorNetworkTx, leaf, `,interface="eth0"`, 200, 270 + offset},
			{cadvisorSandboxStart, leaf, "", float64(now.Unix() - 59), float64(now.Unix() - 59)},
		} {
			fmt.Fprintf(&body, "%s{%s,id=%q%s} %g %d\n", row.name, labels, row.cgroup, row.extra, row.first, from.UnixMilli())
			fmt.Fprintf(&body, "%s{%s,id=%q%s} %g %d\n", row.name, labels, row.cgroup, row.extra, row.last, through.UnixMilli())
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
	client, err := newClient(origin+PromExport, load, SourceCADvisor, q.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	verified := false
	for until := time.Now().Add(15 * time.Second); time.Now().Before(until); time.Sleep(200 * time.Millisecond) {
		points, err := client.Read(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		point := points[uidA]
		if point.Network == nil || point.BlockIO == nil {
			continue
		}
		if len(points) != 1 || !point.From.Equal(from) || !point.Through.Equal(through) ||
			point.CPUMillicores != 25 || point.MemoryBytes != 8192 || *point.Network != (NetworkRates{Receive: 5, Transmit: 7}) ||
			*point.BlockIO != (BlockIORates{Read: 8, Write: 0}) {
			t.Fatalf("direct export escaped the selected Pod or time window: %+v", point)
		}
		verified = true
		break
	}
	if !verified {
		t.Fatal("the direct export returned no verified I/O")
	}
	wrongName := "https://" + net.JoinHostPort("localhost", strconv.Itoa(int(endpoint.Port()))) + PromExport
	wrong, err := newClient(wrongName, load, SourceCADvisor, q.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.Read(t.Context(), q); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("certificate without the endpoint DNS SAN was accepted: %v", err)
	}
	foreign := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(foreign.Close)
	foreignCA := x509.NewCertPool()
	foreignCA.AddCert(foreign.Certificate())
	wrong, err = newClient(origin+PromExport, func() (*tls.Config, error) {
		return &tls.Config{RootCAs: foreignCA, Certificates: []tls.Certificate{pair}}, nil
	}, SourceCADvisor, q.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.Read(t.Context(), q); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("untrusted VictoriaMetrics server was accepted: %v", err)
	}
	q.ClusterID = "other-cluster"
	if _, err := client.Read(t.Context(), q); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("foreign cluster reached the direct workload export: %v", err)
	}
}
