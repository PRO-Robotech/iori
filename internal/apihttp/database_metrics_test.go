// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics"
	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestDatabaseMetricsHTTPRequiresFreshOrderAndCurrentPermissions(t *testing.T) {
	const installation = "installation-test"
	const decision = "40a03bdc-b55f-4944-97dd-dc8a43aecae8"
	const physical = "iori-0123456789abcdef01234567-pg"
	const podUID = "00000000-0000-4000-8000-000000000033"
	source := databaseidentity.SourceID(installation, metricsAddress.AccountID, metricsAddress.ProjectID, metricsAddress.ApplicationID, metricsAddress.EnvironmentID, "primary")
	for _, tc := range []struct {
		name                  string
		status, owners, posts int
	}{
		{"healthy", 200, 2, 1}, {"empty", 200, 2, 1}, {"before current primary", 200, 2, 0},
		{"unknown order", 404, 0, 0}, {"invalid order", 400, 0, 0}, {"no status permission", 403, 0, 0},
		{"no catalog access", 404, 0, 0}, {"no assignment", 503, 0, 0}, {"no ownership", 503, 1, 0},
		{"stale primary evidence", 503, 1, 0}, {"not ready", 503, 1, 0}, {"foreign order", 503, 1, 0},
		{"assignment changed", 503, 2, 1}, {"admission changed", 503, 2, 1}, {"primary changed", 503, 2, 1},
		{"revoked catalog", 404, 2, 1}, {"revoked status", 403, 2, 1}, {"foreign Pod series", 503, 1, 1},
		{"backend offline", 503, 1, 1}, {"extra selector", 400, 0, 0}, {"duplicate start", 400, 0, 0},
		{"overflow", 400, 0, 0}, {"too old", 400, 0, 0}, {"invalid range", 400, 0, 0},
		{"unauthenticated", 401, 0, 0}, {"disabled", 404, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC()
			since := now.Add(-time.Minute)
			end := now.Unix() - 1
			if tc.name == "before current primary" {
				end -= 120
			}
			bounds := fmt.Sprintf("start=%d&end=%d", end-300, end)
			request := "primary"
			switch tc.name {
			case "unknown order":
				request = "missing"
			case "invalid order":
				request = "Bad"
			case "extra selector":
				bounds += "&pod=another"
			case "duplicate start":
				bounds += "&start=1"
			case "overflow":
				bounds = "start=1&end=9223372036854775807"
			case "too old":
				bounds = "start=1&end=2"
			case "invalid range":
				bounds = fmt.Sprintf("start=%d&end=%d", end, end)
			}
			proof := contract.Ownership{ClusterID: "iori-kind", ClusterName: physical, ClusterUID: "00000000-0000-4000-8000-000000000031",
				DatabaseUID: "00000000-0000-4000-8000-000000000032", PodName: physical + "-1", PodUID: podUID, Since: since}
			var posts atomic.Int32
			backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				posts.Add(1)
				if r.Method != http.MethodPost || r.URL.RequestURI() != cnpgmetrics.QueryPath || r.ParseForm() != nil ||
					r.Header.Get("Authorization") != "" || r.Header.Get("AccountID") != "" || r.PostForm.Get("pod") != podUID ||
					r.PostForm.Get("clusterUid") != proof.ClusterUID || r.PostForm.Get("cluster") != "iori-kind" ||
					r.PostForm.Get("start") != fmt.Sprint(since.Add(time.Millisecond-time.Nanosecond).UnixMilli()) {
					t.Errorf("unscoped private query %s %v", r.URL.RequestURI(), r.PostForm)
				}
				if tc.name == "backend offline" {
					http.Error(w, "private backend error", http.StatusServiceUnavailable)
					return
				}
				w.Header().Set("Content-Type", cnpgmetrics.StreamType)
				if tc.name == "empty" {
					return
				}
				labels := map[string]string{"__name__": contract.DatabaseSizeBytes, "cluster_id": "iori-kind", "cnpg_cluster": physical,
					"cnpg_cluster_uid": proof.ClusterUID, "namespace": "prt-cnpg", "pod": physical + "-1", "pod_uid": podUID,
					"container": "postgres", "cnpg_role": "primary", "datname": "application"}
				if tc.name == "foreign Pod series" {
					labels["pod_uid"] = "00000000-0000-4000-8000-000000000034"
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"metric": labels, "timestamps": []int64{end*1000 - 321}, "values": []float64{12345678}})
			}))
			t.Cleanup(backend.Close)
			roots := x509.NewCertPool()
			roots.AddCert(backend.Certificate())
			client, err := cnpgmetrics.NewReloading(backend.URL+cnpgmetrics.QueryPath, func() (*tls.Config, error) {
				return &tls.Config{RootCAs: roots, Certificates: backend.TLS.Certificates}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			auth := &metricsAuthorization{t: t, visible: tc.name != "no catalog access", initial: tc.name != "no status permission"}
			repo := &databaseStatusTestRepository{workloadLogRepository: workloadLogRepository{metricsRepository{address: metricsAddress}}, generation: 3}
			if tc.name == "no assignment" {
				repo.generation = 0
			}
			keys, err := service.NewPreconditionKeys("v1", map[string][]byte{"v1": make([]byte, 32)})
			if err != nil {
				t.Fatal(err)
			}
			reg := metricsRegistration(func(_ context.Context, a store.Address) (bool, error) { return a == metricsAddress, nil })
			svc, err := service.New(repo, auth, reg, metricsManifest{}, keys, service.SpecRules{CurrentVersion: spec.Version4, Normalize: spec.NormalizeV1, DatabaseInstallationID: installation})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := svc.WithDatabaseMetrics(client); err == nil {
				t.Fatal("enabled statistics without an owner")
			}
			reads := 0
			svc, err = svc.WithDatabaseOrderStatus(func(ctx context.Context, basis dborderstatus.Basis) (dborderstatus.Observation, error) {
				reads++
				if !dborderstatus.CNPGMetricsRequested(ctx) || basis.SourceID != source || basis.Address != metricsAddress || basis.AssignmentGeneration != 3 {
					t.Fatalf("unexpected proof request %+v", basis)
				}
				current := proof
				current.ObservedAt = time.Now().UTC()
				current.FreshUntil = current.ObservedAt.Add(time.Second)
				obs := dborderstatus.Observation{Basis: basis, SQLReachable: true, Reason: dborderstatus.PostgreSQLReady, AdmissionDecisionID: decision,
					AdmissionAssignmentGeneration: 2, AdmissionRevision: basis.Revision, AdmissionSpecDigest: basis.SpecDigest,
					ObservedAt: current.ObservedAt, FreshUntil: current.FreshUntil, CNPGMetrics: &current}
				switch tc.name {
				case "no ownership":
					obs.CNPGMetrics = nil
				case "not ready":
					obs.Reason = dborderstatus.WaitingForPostgreSQL
					obs.SQLReachable = false
				case "foreign order":
					obs.Basis.RequestID = "other"
				case "stale primary evidence":
					current.FreshUntil = current.ObservedAt
				}
				if reads == 2 {
					switch tc.name {
					case "revoked catalog":
						auth.visible = false
					case "revoked status":
						auth.initial = false
					case "assignment changed":
						repo.generation++
					case "primary changed":
						current.PodUID = "00000000-0000-4000-8000-000000000034"
					case "admission changed":
						obs.AdmissionDecisionID = "40a03bdc-b55f-4944-97dd-dc8a43aecae9"
					}
				}
				return obs, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if tc.name != "disabled" {
				svc, err = svc.WithDatabaseMetrics(client)
				if err != nil {
					t.Fatal(err)
				}
			}
			handler, err := New(svc, auth, false)
			if err != nil {
				t.Fatal(err)
			}
			target := "/iori/v1/environments/" + metricsAddress.EnvironmentID + "/databaseRequests/" + request + "/metrics?" + bounds
			req := httptest.NewRequest(http.MethodGet, target, nil)
			if tc.name != "unauthenticated" {
				req.Header.Set("Authorization", "Bearer verified-metrics-bearer")
			}
			req.Header.Set("AccountID", "another")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			body := response.Body.String()
			if response.Code != tc.status || reads != tc.owners || int(posts.Load()) != tc.posts ||
				strings.Contains(body, physical) || strings.Contains(body, decision) || strings.Contains(body, podUID) || strings.Contains(body, "private backend") {
				t.Fatalf("got %d, owners %d, posts %d, body %s", response.Code, reads, posts.Load(), body)
			}
			if tc.status != 200 {
				if strings.Contains(body, "12345678") || strings.Contains(body, source) {
					t.Fatalf("unauthorized result %s", body)
				}
				return
			}
			var result contract.PublicResponse
			if response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &result) != nil ||
				result.SourceID != source || result.EnvironmentID != metricsAddress.EnvironmentID || result.Revision != 1 || result.RequestID != "primary" ||
				result.Start != end-300 || result.End != end || len(result.Series) != 7 || result.Series[1].Samples == nil || len(result.Series[1].Samples) != 0 ||
				strings.Join(auth.checks, ",") != "v_readenvironment,v_readrevisionstatus,v_readenvironment,v_readrevisionstatus" {
				t.Fatalf("invalid result %s checks %+v", body, auth.checks)
			}
			first := result.Series[0]
			if tc.name == "healthy" {
				if len(first.Samples) != 1 || first.Samples[0].Value != 12345678 || first.Samples[0].TimestampMillis != end*1000-321 {
					t.Fatalf("sample %+v", first)
				}
			} else if len(first.Samples) != 0 {
				t.Fatalf("invented sample %+v", first)
			}
		})
	}
}
