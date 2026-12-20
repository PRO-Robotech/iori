// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationquery

import (
	"context"
	"crypto/tls"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/workloadusage"
)

func TestTypedWorkloadUsageProxy(t *testing.T) {
	const pod = "12345678-abcd-4234-abcd-123456789abc"
	var exports atomic.Int32
	upstream := localBackend(t, func(w http.ResponseWriter, r *http.Request) {
		exports.Add(1)
		if r.Method != http.MethodPost || r.URL.RequestURI() != workloadusage.PromExport || r.ParseForm() != nil ||
			len(r.PostForm) != 3 || !strings.Contains(r.PostForm.Get("match[]"), `cluster_id="test-cluster",pod_uid=~"`+pod+`"`) ||
			r.Header.Get("Authorization") != "" || r.Header.Get("AccountID") != "" {
			t.Error("private resource endpoint did not generate its own scoped export")
		}
		w.Header().Set("Content-Type", "application/stream+json; charset=utf-8")
	})
	handler := newQueryHandler(func() (*observationregistry.Registry, error) {
		t.Error("worker resources depended on an HTTP route binding")
		return nil, nil
	}, upstream)
	handler.workloadCluster = "test-cluster"
	now := time.Now().UTC().Truncate(time.Millisecond)
	form := url.Values{
		"cluster": {"test-cluster"}, "pod": {pod},
		"start": {fmt.Sprint(now.Add(-40 * time.Second).UnixMilli())}, "end": {fmt.Sprint(now.UnixMilli())},
	}
	request := func(code int, path string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", formType)
		r.Header.Set("Accept", workloadusage.StreamType)
		r.Header.Set("Authorization", "Bearer local-fixture")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("HTTP %d, want %d: %s", w.Code, code, w.Body.String())
		}
	}
	request(http.StatusOK, workloadusage.QueryPath)
	request(http.StatusNotFound, workloadusage.PromExport)
	form.Set("cluster", "other-cluster")
	request(http.StatusBadRequest, workloadusage.QueryPath)
	form.Set("cluster", "test-cluster")
	form.Set("match[]", "unrelated_metric")
	request(http.StatusBadRequest, workloadusage.QueryPath)
	if exports.Load() != 1 {
		t.Fatal("a refused or unscoped request reached Victoria")
	}
}

func TestNativeCADvisorIOThroughQueryOwner(t *testing.T) {
	address := os.Getenv("IORI_TEST_WORKLOAD_VICTORIA_LISTENER")
	if address == "" {
		t.Skip("run with the pinned vmagent and Victoria workload fixture")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" || port == "" {
		t.Fatal("the native fixture requires a loopback listener")
	}
	from, fromErr := strconv.ParseInt(os.Getenv("IORI_TEST_WORKLOAD_SAMPLE_FROM"), 10, 64)
	through, throughErr := strconv.ParseInt(os.Getenv("IORI_TEST_WORKLOAD_SAMPLE_THROUGH"), 10, 64)
	t.Setenv("IORI_WORKLOAD_USAGE_CLUSTER_ID", "iori-kind")
	const pod = "12345678-abcd-4234-abcd-123456789abc"
	q := workloadusage.Selection{ClusterID: "iori-kind", PodUIDs: []string{pod}, Start: time.UnixMilli(from), End: time.UnixMilli(through), IncludeIO: true}
	if fromErr != nil || throughErr != nil || !q.Valid(time.Now()) {
		t.Fatal("the native fixture requires a fresh pair of actual sample timestamps")
	}
	upstream := backendTransport()
	upstream.DialContext = func(ctx context.Context, network, target string) (net.Conn, error) {
		if target != "vmsingle-iori-observability.prt-observability.svc:8428" {
			return nil, fmt.Errorf("unexpected fixture target %s", target)
		}
		return new(net.Dialer).DialContext(ctx, network, address)
	}
	t.Cleanup(upstream.CloseIdleConnections)
	material := newTLSMaterial(t)
	proxy := startQueryProxy(t, NewServer(registryReader(t), upstream, material.certFile, material.keyFile, material.caFile))
	client, err := workloadusage.NewWithSource(proxy+workloadusage.QueryPath, func() (*tls.Config, error) {
		return material.credentials(material.client), nil
	}, workloadusage.SourceCADvisor)
	if err != nil {
		t.Fatal(err)
	}
	points, err := client.Read(t.Context(), q)
	point := points[pod]
	if err != nil || len(points) != 1 || point.MemoryBytes != 8192 || point.Network == nil || point.BlockIO == nil ||
		!point.From.Equal(q.Start) || !point.Through.Equal(q.End) || point.CPUMillicores <= 0 {
		t.Fatalf("native cohort readback: %+v, %v", point, err)
	}
	for _, value := range []struct{ observed, ratio float64 }{
		{point.Network.Receive, 0.512}, {point.Network.Transmit, 1.024}, {point.BlockIO.Read, 0.128}, {point.BlockIO.Write, 0.256},
	} {
		if math.Abs(value.observed-point.CPUMillicores*value.ratio) > 1e-9 {
			t.Fatalf("rate %f disagrees with the vmagent fixture's counters", value.observed)
		}
	}
}
