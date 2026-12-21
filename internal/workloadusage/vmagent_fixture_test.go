// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

//go:build iori_vmagent_fixture

package workloadusage

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/workloadusage/contract"
)

// The kubelet workload usage harness provides samples written by vmagent.
func TestWorkloadUsageFromVMAgent(t *testing.T) {
	var fixture struct {
		Address, CA, UntrustedCA string
		ClientCert, ClientKey    string
		Pod                      string
		From, Through            int64
		Step                     float64
	}
	if err := json.Unmarshal([]byte(os.Getenv("IORI_TEST_VM_SCRAPE")), &fixture); err != nil {
		t.Fatalf("missing or invalid vmagent fixture: %v", err)
	}
	endpoint, err := netip.ParseAddrPort(fixture.Address)
	if err != nil || endpoint.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) || endpoint.Port() == 0 {
		t.Fatal("expected a loopback VictoriaMetrics fixture")
	}
	from, through := time.UnixMilli(fixture.From), time.UnixMilli(fixture.Through)
	if !contract.ValidPodUID(fixture.Pod) || fixture.Step <= 0 || through.Sub(from) < 5*time.Second {
		t.Fatal("expected a Pod UID, a counter step, and a valid scrape interval")
	}
	pair, err := tls.LoadX509KeyPair(fixture.ClientCert, fixture.ClientKey)
	if err != nil {
		t.Fatalf("load the loopback fixture identity: %v", err)
	}
	newReader := func(address, caFile string) *Client {
		t.Helper()
		pem, err := os.ReadFile(caFile)
		roots := x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(pem) {
			t.Fatalf("load the loopback fixture CA %q: %v", caFile, err)
		}
		// The shared constructor exercises the direct selector path with a loopback
		// listener. Only the exact installed URL accepts a server-only configuration.
		reader, err := newClient("https://"+address+PromExport, func() (*tls.Config, error) {
			return &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}, nil
		}, SourceCADvisor, "iori-kind")
		if err != nil {
			t.Fatal(err)
		}
		return reader
	}
	q := Selection{ClusterID: "iori-kind", PodUIDs: []string{fixture.Pod}, Start: from, End: through, IncludeIO: true}
	reader := newReader(fixture.Address, fixture.CA)
	points, err := reader.Read(t.Context(), q)
	if err != nil {
		t.Fatalf("read the selected scrape samples: %v", err)
	}
	point := points[fixture.Pod]
	if len(points) != 1 || !point.From.Equal(from) || !point.Through.Equal(through) {
		t.Fatalf("expected only Pod %s from %s through %s, got %+v", fixture.Pod, from, through, points)
	}
	milliseconds := float64(fixture.Through - fixture.From)
	seconds := milliseconds / 1000
	if point.CPUMillicores != fixture.Step*125000/milliseconds || point.MemoryBytes != 8192 {
		t.Fatalf("unexpected selected CPU and memory: %+v", point)
	}
	if point.BlockIO == nil || *point.BlockIO != (BlockIORates{Read: fixture.Step * 16 / seconds, Write: fixture.Step * 32 / seconds}) ||
		point.Network == nil || *point.Network != (NetworkRates{Receive: fixture.Step * 64 / seconds, Transmit: fixture.Step * 128 / seconds}) {
		t.Fatalf("unexpected selected disk and network: block=%+v network=%+v status=%q", point.BlockIO, point.Network, point.IOStatus)
	}
	wrongName := net.JoinHostPort("localhost", strconv.Itoa(int(endpoint.Port())))
	if _, err := newReader(wrongName, fixture.CA).Read(t.Context(), q); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("VictoriaMetrics certificate without a matching DNS SAN was accepted: %v", err)
	}
	if _, err := newReader(fixture.Address, fixture.UntrustedCA).Read(t.Context(), q); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("VictoriaMetrics certificate from an untrusted CA was accepted: %v", err)
	}
	q.ClusterID = "other-cluster"
	if _, err := reader.Read(t.Context(), q); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("the VictoriaMetrics reader accepted a foreign cluster: %v", err)
	}
}
