// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func metricsOrderFixture() CNPGTenantMetricsTarget {
	namespace := fixtureTarget().NamespaceTarget
	namespace.Namespace = "prt-cnpg"
	return CNPGTenantMetricsTarget{Namespace: namespace, ClusterUID: uid(856), Order: dborderowner.EffectOrder{
		Key: dborderowner.Key{Scope: namespace.Scope, RequestID: "notes"}, AttemptID: uid(857), DecisionID: uid(858),
	}}
}

func newMetricsAPI(t *testing.T, handler http.HandlerFunc) CNPGTenantMetricsConfig {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer service-account-test" {
			t.Error("missing expected local fixture identity")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return CNPGTenantMetricsConfig{
		Origin: server.URL, CAFile: "/fixture/ca.crt", RootCAs: roots,
		ServerSPKI: sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo), Timeout: 3 * time.Second,
		Credentials: func(context.Context) (string, error) { return "service-account-test", nil },
	}
}

func metricsMissing(t *testing.T, w http.ResponseWriter, name, group, resource string) {
	t.Helper()
	w.WriteHeader(http.StatusNotFound)
	if err := json.NewEncoder(w).Encode(map[string]any{
		"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "NotFound", "code": http.StatusNotFound,
		"details": map[string]string{"name": name, "group": group, "kind": resource},
	}); err != nil {
		t.Error(err)
	}
}

func metricsDisconnect(t *testing.T, w http.ResponseWriter) {
	t.Helper()
	conn, _, err := w.(http.Hijacker).Hijack()
	if err != nil {
		t.Error(err)
		return
	}
	_ = conn.Close()
}

func TestCNPGTenantMetricsScrapeIdempotentKubernetesLifecycle(t *testing.T) {
	target := metricsOrderFixture()
	desired, err := target.object()
	if err != nil {
		t.Fatal(err)
	}
	path := cnpgMetricsPath + "/" + desired.Metadata.Name
	var mu sync.Mutex
	var live *cnpgMetricsObject
	var posts, deletes, confirms int
	var swapOnDelete bool
	cfg := newMetricsAPI(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == path:
			if live == nil {
				metricsMissing(t, w, desired.Metadata.Name, "operator.victoriametrics.com", "vmpodscrapes")
				return
			}
			_ = json.NewEncoder(w).Encode(live)
		case r.Method == http.MethodPost && r.URL.Path == cnpgMetricsPath:
			posts++
			if r.URL.Query().Get("fieldValidation") != "Strict" || live != nil {
				t.Error("unexpected CREATE")
			}
			var actual cnpgMetricsObject
			if err := json.NewDecoder(r.Body).Decode(&actual); err != nil || !reflect.DeepEqual(actual, desired) {
				t.Error("CREATE did not submit the exact desired object")
			}
			actual.Metadata.UID, actual.Metadata.ResourceVersion = uid(859), "17"
			live = &actual
			metricsDisconnect(t, w)
		case r.Method == http.MethodDelete && r.URL.Path == path:
			deletes++
			var options struct {
				APIVersion    string            `json:"apiVersion"`
				Kind          string            `json:"kind"`
				Preconditions map[string]string `json:"preconditions"`
			}
			if err := json.NewDecoder(r.Body).Decode(&options); err != nil || options.APIVersion != "v1" ||
				options.Kind != "DeleteOptions" || !reflect.DeepEqual(options.Preconditions, map[string]string{"uid": uid(859), "resourceVersion": "17"}) {
				t.Error("DELETE lacked exact preconditions")
			}
			if swapOnDelete {
				live.Metadata.UID, live.Metadata.ResourceVersion = uid(860), "18"
				w.WriteHeader(http.StatusConflict)
				return
			}
			live = nil
			metricsDisconnect(t, w)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	scrapes, err := NewCNPGTenantMetricsScrapes(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	confirm := func(context.Context) error { confirms++; return nil }
	if err := scrapes.Ensure(ctx, target, func(context.Context) error { return dborderowner.ErrDenied }); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("stale authority = %v", err)
	}
	for range 2 {
		if err := scrapes.Ensure(ctx, target, confirm); err != nil {
			t.Fatal(err)
		}
	}
	foreign := target
	foreign.ClusterUID = uid(861)
	if err := scrapes.Ensure(ctx, foreign, confirm); !errors.Is(err, dborderowner.ErrConflict) {
		t.Fatalf("foreign existing scrape = %v", err)
	}
	if err := scrapes.Remove(ctx, foreign, func(context.Context) (bool, error) {
		t.Error("foreign scrape reached retirement authority")
		return true, nil
	}); !errors.Is(err, dborderowner.ErrConflict) {
		t.Fatalf("foreign retirement = %v", err)
	}
	if err := scrapes.Remove(ctx, target, func(context.Context) (bool, error) { return false, dborderowner.ErrUnavailable }); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("unknown retirement = %v", err)
	}
	retire := func(context.Context) (bool, error) { return true, nil }
	for range 2 {
		if err := scrapes.Remove(ctx, target, retire); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	if posts != 1 || deletes != 1 || confirms != 1 {
		t.Errorf("CREATE=%d DELETE=%d confirmations=%d", posts, deletes, confirms)
	}
	swapOnDelete = true
	mu.Unlock()
	if err := scrapes.Ensure(ctx, target, confirm); err != nil {
		t.Fatal(err)
	}
	if err := scrapes.Remove(ctx, target, retire); !errors.Is(err, dborderowner.ErrConflict) {
		t.Fatalf("concurrent replacement = %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if live == nil || live.Metadata.UID != uid(860) {
		t.Fatal("concurrent replacement changed")
	}
}

func TestCNPGTenantMetricsScrapeScopeAndDiscovery(t *testing.T) {
	target := metricsOrderFixture()
	object, err := target.object()
	if err != nil {
		t.Fatal(err)
	}
	object.Metadata.UID, object.Metadata.ResourceVersion = uid(859), "17"
	spec := object.Spec
	selectPods := map[string]any{"matchLabels": map[string]any{"cnpg.io/podRole": "instance"}}
	if !reflect.DeepEqual(spec["selector"], selectPods) ||
		!reflect.DeepEqual(spec["namespaceSelector"], map[string]any{"matchNames": []any{"prt-cnpg"}}) {
		t.Fatal("expected a namespace-scoped shared discovery selector")
	}
	endpoint := spec["podMetricsEndpoints"].([]any)[0].(map[string]any)
	tls := endpoint["tlsConfig"].(map[string]any)
	if endpoint["scheme"] != "https" || endpoint["follow_redirects"] != false ||
		!reflect.DeepEqual(tls, map[string]any{"serverName": object.Metadata.Name + "-rw.prt-cnpg.svc", "caFile": "/etc/iori/cnpg/iori/ca.crt"}) {
		t.Fatalf("unexpected exporter TLS: %v", tls)
	}
	relabel := endpoint["relabelConfigs"].([]any)
	if relabel[0].(map[string]any)["regex"] != object.Metadata.Name || relabel[1].(map[string]any)["regex"] != "postgres;9187" ||
		relabel[2].(map[string]any)["replacement"] != target.Namespace.ClusterID ||
		relabel[4].(map[string]any)["replacement"] != target.ClusterUID {
		t.Fatal("incorrect per-order relabeling")
	}
	extra, err := target.object()
	if err != nil {
		t.Fatal(err)
	}
	extra.Metadata.UID, extra.Metadata.ResourceVersion = uid(862), "18"
	extra.Metadata.Labels[cnpgMetricsOwner] = "unrelated-owner"
	cfg := newMetricsAPI(t, func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if r.Method != http.MethodGet || r.URL.Path != cnpgMetricsPath || query.Get("continue") != "exact+page/" ||
			query.Get("limit") != "32" || query.Get("labelSelector") != cnpgMetricsLabel+"=cnpg-tenant,"+cnpgMetricsOwner+"=iori-controller" {
			t.Error("incorrect paged selector")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "VMPodScrapeList", "apiVersion": cnpgMetricsAPI,
			"metadata": map[string]string{"continue": "next-page"}, "items": []cnpgMetricsObject{object, extra}})
	})
	scrapes, err := NewCNPGTenantMetricsScrapes(cfg)
	if err != nil {
		t.Fatal(err)
	}
	items, next, err := scrapes.List(t.Context(), "exact+page/")
	if err != nil || next != "next-page" || !reflect.DeepEqual(items, []CNPGTenantMetricsTarget{target}) {
		t.Fatalf("page = %v, %q, %v", items, next, err)
	}
}

func TestCNPGTenantMetricsClusterAbsenceRequiresExactKubernetesEvidence(t *testing.T) {
	target := metricsOrderFixture()
	object, err := target.object()
	if err != nil {
		t.Fatal(err)
	}
	name := object.Metadata.Name
	reader := WriterIdentity{Username: "system:serviceaccount:prt-cnpg:cnpg-order-item-reader", UID: uid(863)}
	for _, tc := range []struct {
		name       string
		status     int
		actualUID  string
		missing    string
		wrongActor bool
		gone       bool
		failure    bool
	}{
		{name: "exact live UID", status: http.StatusOK, actualUID: target.ClusterUID},
		{name: "replacement UID", status: http.StatusOK, actualUID: uid(864), gone: true},
		{name: "current API confirms missing", status: http.StatusNotFound, missing: name, gone: true},
		{name: "different missing name", status: http.StatusNotFound, missing: "unrelated", failure: true},
		{name: "unavailable", status: http.StatusServiceUnavailable, failure: true},
		{name: "wrong actor", status: http.StatusNotFound, missing: name, wrongActor: true, failure: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newMetricsAPI(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/apis/authentication.k8s.io/v1/selfsubjectreviews":
					reply := reader.UID
					if tc.wrongActor {
						reply = uid(865)
					}
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview", "status": map[string]any{
							"userInfo": map[string]string{"username": reader.Username, "uid": reply},
						},
					})
				case "/api/v1/namespaces/prt-cnpg":
					_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": "v1", "kind": "Namespace",
						"metadata": map[string]any{"name": "prt-cnpg", "uid": target.Namespace.NamespaceUID, "resourceVersion": "33"},
						"status":   map[string]string{"phase": "Active"},
					})
				case "/apis/postgresql.cnpg.io/v1/namespaces/prt-cnpg/clusters/" + name:
					if tc.wrongActor {
						t.Error("wrong identity reached the Cluster read")
					}
					switch tc.status {
					case http.StatusNotFound:
						metricsMissing(t, w, tc.missing, "postgresql.cnpg.io", "clusters")
					case http.StatusOK:
						_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": cnpgGroup + "/" + cnpgVersion, "kind": "Cluster",
							"metadata": map[string]string{"namespace": "prt-cnpg", "name": name, "uid": tc.actualUID, "resourceVersion": "19"}})
					default:
						w.WriteHeader(tc.status)
					}
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			})
			read, err := NewCNPGTenantMetricsClusterAbsenceReader(cfg, reader, target.Namespace.Scope.InstallationID,
				target.Namespace.ClusterID, target.Namespace.NamespaceUID)
			if err != nil {
				t.Fatal(err)
			}
			if gone, err := read(t.Context(), target); gone != tc.gone || (err != nil) != tc.failure {
				t.Fatalf("gone=%t err=%v", gone, err)
			}
		})
	}
}
