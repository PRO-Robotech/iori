// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kube

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

func uid(value int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", value) }

func metricTarget(t *testing.T, now time.Time) Target {
	t.Helper()
	address := store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	scope := dborderowner.Scope{InstallationID: "installation", Address: address}
	const request = "notes"
	digest := "sha256:" + strings.Repeat("a", 64)
	publication := dborderowner.Publication{
		Key: dborderowner.Key{Scope: scope, RequestID: request}, AttemptID: uid(1),
		Resources: dborderowner.Resources{ClusterID: "iori-kind", NamespaceUID: uid(2), DatabaseClusterUID: uid(3), DatabaseUID: uid(4)},
		Binding: dborderowner.Binding{SourceID: databaseidentity.SourceID(scope.InstallationID, address.AccountID,
			address.ProjectID, address.ApplicationID, address.EnvironmentID, request), LogicalVersion: "initial"},
		SourceDigest: digest, EvidenceDigest: digest, PublishedAt: now.Add(-25 * time.Minute),
	}
	derived, err := TargetFromPublication(publication, uid(5))
	if err != nil {
		t.Fatal(err)
	}
	return derived
}

func TestCNPGMetricsOwnershipStrictNativeReads(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	target := metricTarget(t, now)
	podName := target.ClusterName + "-1"
	for _, tc := range []struct {
		name         string
		statusSwitch bool
		ownerUID     string
		databaseUID  string
		readUID      string
		exporterTLS  bool
		logs         bool
		databaseAge  time.Duration
		want         error
	}{
		{name: "current primary", ownerUID: target.ClusterUID, databaseUID: target.DatabaseUID, readUID: uid(17), exporterTLS: true},
		{name: "switchover", statusSwitch: true, ownerUID: target.ClusterUID, databaseUID: target.DatabaseUID, readUID: uid(17), exporterTLS: true, want: contract.ErrOwnership},
		{name: "different Cluster owner", ownerUID: uid(6), databaseUID: target.DatabaseUID, readUID: uid(17), exporterTLS: true, want: contract.ErrOwnership},
		{name: "replaced Database", ownerUID: target.ClusterUID, databaseUID: uid(7), readUID: uid(17), exporterTLS: true, want: contract.ErrOwnership},
		{name: "wrong reader identity", ownerUID: target.ClusterUID, databaseUID: target.DatabaseUID, readUID: uid(18), exporterTLS: true, want: contract.ErrOwnership},
		{name: "old non-TLS profile", ownerUID: target.ClusterUID, databaseUID: target.DatabaseUID, readUID: uid(17), want: contract.ErrOwnership},
		{name: "logs without exporter", ownerUID: target.ClusterUID, databaseUID: target.DatabaseUID, readUID: uid(17), logs: true, databaseAge: time.Minute},
		{name: "logs with a replaced Database", ownerUID: target.ClusterUID, databaseUID: uid(7), readUID: uid(17), logs: true, want: contract.ErrOwnership},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nativeReads := 0
			databaseAge := tc.databaseAge
			if databaseAge == 0 {
				databaseAge = time.Hour
			}
			marshal := func(w http.ResponseWriter, apiVersion, kind string, metadata, body map[string]any) {
				t.Helper()
				base := map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": metadata}
				for key, value := range body {
					base[key] = value
				}
				if err := json.NewEncoder(w).Encode(base); err != nil {
					t.Error(err)
				}
			}
			meta := func(name, objectNS, objectUID string, created time.Time) map[string]any {
				return map[string]any{"name": name, "namespace": objectNS, "uid": objectUID, "resourceVersion": "11", "creationTimestamp": created.UTC()}
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer cnpg-reader-fixture" || r.URL.RawQuery != "" {
					t.Error("wrong credentials or query")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if r.Method != http.MethodGet && r.URL.Path != "/apis/authentication.k8s.io/v1/selfsubjectreviews" {
					t.Error("unexpected Kubernetes write")
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				switch r.URL.Path {
				case "/apis/authentication.k8s.io/v1/selfsubjectreviews":
					w.WriteHeader(http.StatusCreated)
					marshal(w, "authentication.k8s.io/v1", "SelfSubjectReview", nil,
						map[string]any{"status": map[string]any{"userInfo": map[string]string{"username": ReaderUsername, "uid": tc.readUID}}})
				case corePath + namespace:
					marshal(w, "v1", "Namespace", meta(namespace, "", target.NamespaceUID, now.Add(-2*time.Hour)),
						map[string]any{"status": map[string]string{"phase": "Active"}})
				case cnpgPath + "clusters/" + target.ClusterName:
					nativeReads++
					next := podName
					if tc.statusSwitch && nativeReads > 1 {
						next = target.ClusterName + "-2"
					}
					marshal(w, cnpgAPI, "Cluster", meta(target.ClusterName, namespace, target.ClusterUID, now.Add(-time.Hour)),
						map[string]any{"status": clusterStatus{CurrentPrimary: podName, TargetPrimary: next,
							InstanceNames: []string{podName}, CurrentPrimaryTimestamp: now.Add(-15 * time.Minute)},
							"spec": map[string]any{"monitoring": map[string]any{"tls": map[string]bool{"enabled": tc.exporterTLS},
								"disableDefaultQueries": false}}})
				case cnpgPath + "databases/" + target.DatabaseName:
					marshal(w, cnpgAPI, "Database", meta(target.DatabaseName, namespace, tc.databaseUID, now.Add(-databaseAge)),
						map[string]any{"spec": map[string]any{"name": database, "cluster": map[string]string{"name": target.ClusterName}}})
				case corePath + namespace + "/pods/" + podName:
					podMeta := meta(podName, namespace, uid(19), now.Add(-30*time.Minute))
					podMeta["ownerReferences"] = []map[string]any{{"apiVersion": cnpgAPI, "kind": "Cluster", "name": target.ClusterName,
						"uid": tc.ownerUID, "controller": true}}
					podMeta["labels"] = map[string]string{"cnpg.io/cluster": target.ClusterName, "cnpg.io/podRole": "instance", "cnpg.io/instanceRole": "primary"}
					marshal(w, "v1", "Pod", podMeta, map[string]any{"status": map[string]any{
						"phase": "Running", "conditions": []map[string]string{{"type": "Ready", "status": "True"}},
						"containerStatuses": []map[string]any{{"name": "postgres", "ready": true,
							"state": map[string]any{"running": map[string]any{"startedAt": now.Add(-5 * time.Minute)}}}},
					}})
				default:
					t.Errorf("unexpected Kubernetes path %q", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(server.Close)
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			reader, err := NewOwnershipReader(OwnershipReaderConfig{Origin: server.URL, CAFile: "/fixture/CA", Roots: roots,
				ServerSPKI: sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo), ReaderUID: uid(17), Timeout: time.Second,
				Credentials: func(context.Context) (string, error) { return "cnpg-reader-fixture", nil }})
			if err != nil {
				t.Fatal(err)
			}
			read := reader.Observe
			if tc.logs {
				read = reader.ObserveLogs
			}
			proof, err := read(t.Context(), target)
			if !errors.Is(err, tc.want) {
				t.Fatalf("observe returned %v, want %v", err, tc.want)
			}
			if err == nil && (!proof.Valid(time.Now()) || proof.PodName != podName || proof.PodUID != uid(19) ||
				proof.ClusterUID != target.ClusterUID || proof.DatabaseUID != target.DatabaseUID || !proof.Since.Equal(now.Add(-min(5*time.Minute, databaseAge)))) {
				t.Fatalf("incorrect ownership interval: %+v", proof)
			}
		})
	}
}
