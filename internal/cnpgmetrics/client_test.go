// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cnpgmetrics

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
)

func TestCNPGMetricsOneExportAndRecheck(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	const cluster = "iori-fedcba987654321001234567-pg"
	proof := Ownership{ClusterID: "iori-kind", ClusterName: cluster, ClusterUID: "00000000-0000-4000-8000-000000000031",
		DatabaseUID: "00000000-0000-4000-8000-000000000032",
		PodName:     cluster + "-1", PodUID: "00000000-0000-4000-8000-000000000033", Since: now.Add(-time.Minute).Add(time.Microsecond),
		ObservedAt: now.Add(-time.Millisecond), FreshUntil: now.Add(5 * time.Second)}
	q := Query{Start: now.Add(-15 * time.Minute).UnixMilli(), End: now.UnixMilli()}
	for _, tc := range []struct {
		name           string
		sampleMutation func(map[string]string)
		changeOwner    bool
		want           error
	}{
		{name: "one request all metrics"},
		{name: "sibling DB name", sampleMutation: func(labels map[string]string) { labels["datname"] = "bootstrap" }, want: ErrOwnership},
		{name: "foreign Cluster UID", sampleMutation: func(labels map[string]string) { labels["cnpg_cluster_uid"] = "00000000-0000-4000-8000-000000000034" }, want: ErrOwnership},
		{name: "foreign Pod UID", sampleMutation: func(labels map[string]string) { labels["pod_uid"] = "00000000-0000-4000-8000-000000000035" }, want: ErrOwnership},
		{name: "primary changed during export", changeOwner: true, want: ErrOwnership},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				posts.Add(1)
				if r.Method != http.MethodPost || r.URL.RequestURI() != QueryPath || r.ParseForm() != nil {
					t.Error("unexpected private metrics request")
				}
				export, ok := VictoriaForm(r.PostForm, proof.ClusterID, time.Now())
				selector := export.Get("match[]")
				for _, metric := range contract.Metrics() {
					if !strings.Contains(selector, metric) {
						t.Errorf("export omitted metric %q", metric)
					}
				}
				if !ok || export.Get("start") != time.UnixMilli(proof.Since.UnixMilli()+1).UTC().Format(time.RFC3339Nano) ||
					export.Get("end") != proof.ObservedAt.UTC().Format(time.RFC3339Nano) ||
					!strings.Contains(selector, `datname="application"`) || !strings.Contains(selector, proof.PodUID) {
					t.Errorf("export escaped the proof: %v", export)
				}
				labels := map[string]string{"__name__": contract.DatabaseSizeBytes,
					"cluster_id": proof.ClusterID, "cnpg_cluster": proof.ClusterName, "cnpg_cluster_uid": proof.ClusterUID,
					"namespace": namespace, "pod": proof.PodName, "pod_uid": proof.PodUID,
					"container": "postgres", "cnpg_role": "primary", "datname": database}
				if tc.sampleMutation != nil {
					tc.sampleMutation(labels)
				}
				w.Header().Set("Content-Type", StreamType)
				_ = json.NewEncoder(w).Encode(map[string]any{"metric": labels,
					"timestamps": []int64{now.Add(-time.Second).UnixMilli()}, "values": []float64{8192}})
			}))
			t.Cleanup(server.Close)
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			metrics, err := NewReloading(server.URL+QueryPath, func() (*tls.Config, error) {
				return &tls.Config{RootCAs: roots, Certificates: server.TLS.Certificates}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			var reads int
			got, err := metrics.Read(t.Context(), q, func(context.Context) (Ownership, error) {
				reads++
				current := proof
				if reads == 2 {
					current.ObservedAt = time.Now().UTC()
					if tc.changeOwner {
						current.PodUID = "00000000-0000-4000-8000-000000000036"
					}
				}
				return current, nil
			})
			if !errors.Is(err, tc.want) || posts.Load() != 1 {
				t.Fatalf("read=%v posts=%d", err, posts.Load())
			}
			if err == nil && (reads != 2 || !got.Valid(q) || len(got.Series[0].Samples) != 1 ||
				got.Series[0].Samples[0].Value != 8192 || len(got.Series[1].Samples) != 0) {
				t.Fatalf("did not preserve independent empty series: %+v", got)
			}
		})
	}
}

func TestCNPGMetricsEmptyWindowStillRechecksOwnership(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	const cluster = "iori-fedcba987654321001234567-pg"
	proof := Ownership{ClusterID: "iori-kind", ClusterName: cluster, ClusterUID: "00000000-0000-4000-8000-000000000031",
		DatabaseUID: "00000000-0000-4000-8000-000000000032", PodName: cluster + "-1", PodUID: "00000000-0000-4000-8000-000000000033",
		Since: now.Add(-time.Minute), ObservedAt: now, FreshUntil: now.Add(5 * time.Second)}
	q := Query{Start: now.Add(-10 * time.Minute).UnixMilli(), End: now.Add(-2 * time.Minute).UnixMilli()}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("unowned time reached Victoria")
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := NewReloading(server.URL+QueryPath, func() (*tls.Config, error) {
		return &tls.Config{RootCAs: roots, Certificates: server.TLS.Certificates}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, replaces := range []bool{false, true} {
		var reads int
		result, err := client.Read(t.Context(), q, func(context.Context) (Ownership, error) {
			reads++
			current := proof
			if reads == 2 {
				current.ObservedAt = time.Now().UTC()
				if replaces {
					current.PodUID = "00000000-0000-4000-8000-000000000034"
				}
			}
			return current, nil
		})
		if reads != 2 {
			t.Fatalf("only %d ownership checks", reads)
		}
		if replaces {
			if !errors.Is(err, ErrOwnership) {
				t.Fatalf("replacement during empty read = %v", err)
			}
		} else if err != nil || !result.Valid(q) {
			t.Fatalf("empty read = %+v, %v", result, err)
		}
	}
}

func TestCNPGMetricsExportRejectsAmbiguousRows(t *testing.T) {
	const cluster = "iori-fedcba987654321001234567-pg"
	scope := selection{Query: Query{Start: 1000, End: 2000}, ClusterID: "iori-kind", ClusterName: cluster,
		ClusterUID: "00000000-0000-4000-8000-000000000031", PodName: cluster + "-1", PodUID: "00000000-0000-4000-8000-000000000033"}
	labels := map[string]string{"__name__": contract.DatabaseSizeBytes, "cluster_id": scope.ClusterID,
		"cnpg_cluster": cluster, "cnpg_cluster_uid": scope.ClusterUID, "namespace": namespace, "pod": scope.PodName,
		"pod_uid": scope.PodUID, "container": "postgres", "cnpg_role": "primary", "datname": database}
	row, err := json.Marshal(map[string]any{"metric": labels, "timestamps": []int64{1500}, "values": []float64{3}})
	if err != nil {
		t.Fatal(err)
	}
	raw := string(row) + "\n"
	series, err := readSamples([]byte(raw+raw), scope, scope.Query)
	if err != nil || len(series.Series[0].Samples) != 1 {
		t.Fatalf("identical rows: %+v %v", series, err)
	}
	for _, other := range []string{
		string(row),
		strings.Replace(raw, `"pod_uid":`, `"pod_uid":"other","pod_uid":`, 1),
		strings.Replace(raw, `"metric":`, `"Metric":`, 1),
		strings.Replace(raw, `"values":`, `"values":[8],"values":`, 1),
		strings.Replace(raw, `"values":[3]`, `"values":[null]`, 1),
		strings.Replace(raw, `"values":[3]`, `"values":[4]`, 1),
		strings.Replace(raw, `"timestamps":[1500]`, `"timestamps":[999]`, 1),
		strings.Replace(raw, `"pod_uid":`, `"unexpected":"row change","pod_uid":`, 1),
	} {
		if got, err := readSamples([]byte(raw+other), scope, scope.Query); err == nil || got.Series != nil {
			t.Fatalf("returned ambiguous result %+v", got)
		}
	}
}
