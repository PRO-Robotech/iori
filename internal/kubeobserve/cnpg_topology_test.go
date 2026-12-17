// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

func TestCNPGTopologyReadsExactLiveObjects(t *testing.T) {
	const clusterPath = "/apis/postgresql.cnpg.io/v1/namespaces/prt-iori/clusters/iori-control-postgres"
	const podPath = "/api/v1/namespaces/prt-iori/pods/"
	const clusterUID = "66215ba7-6e1b-4e8f-82b6-a032bd00935c"
	const primaryUID = "66215ba7-6e1b-4e8f-82b6-a032bd00935d"
	const standbyUID = "66215ba7-6e1b-4e8f-82b6-a032bd00935e"
	topology := walauthority.CNPGTopology{
		Namespace: "prt-iori", ClusterName: "iori-control-postgres", ClusterUID: clusterUID,
		Primary: walauthority.CNPGInstance{
			PeerIdentity: "cnpg-" + primaryUID, PodName: "iori-control-postgres-1", PodUID: primaryUID,
			PodIP: netip.MustParseAddr("10.244.0.10"),
		},
		Standby: walauthority.CNPGInstance{
			PeerIdentity: "cnpg-" + standbyUID, PodName: "iori-control-postgres-2", PodUID: standbyUID,
			PodIP: netip.MustParseAddr("10.244.0.11"),
		},
	}
	clusterJSON := fmt.Sprintf(`{"apiVersion":"postgresql.cnpg.io/v1","kind":"Cluster",
		"metadata":{"name":"iori-control-postgres","namespace":"prt-iori","uid":%q,"resourceVersion":"cnpg-rev"},
		"status":{"currentPrimary":"iori-control-postgres-1","targetPrimary":"iori-control-postgres-1"}}`, clusterUID)
	podJSON := func(instance walauthority.CNPGInstance, version string) string {
		return fmt.Sprintf(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":%q,"namespace":"prt-iori","uid":%q,"resourceVersion":%q,
			"ownerReferences":[{"apiVersion":"postgresql.cnpg.io/v1","kind":"Cluster","controller":true,"name":"iori-control-postgres","uid":%q}]},
			"spec":{"nodeName":"kind-control-plane"},"status":{"phase":"Running","podIP":%q,"conditions":[{"type":"Ready","status":"True"}]}}`,
			instance.PodName, instance.PodUID, version, clusterUID, instance.PodIP.String())
	}
	for _, test := range []struct {
		name, path, from, to string
		status               int
		want                 error
		overlap              bool
	}{
		{name: "current topology", overlap: true},
		{name: "recreated cluster", path: clusterPath, from: clusterUID, to: standbyUID, want: ErrInvalidResponse, overlap: true},
		{name: "primary promotion pending", path: clusterPath, from: `"targetPrimary":"iori-control-postgres-1"`, to: `"targetPrimary":"iori-control-postgres-2"`, want: ErrInvalidResponse},
		{name: "wrong current primary", path: clusterPath, from: `"currentPrimary":"iori-control-postgres-1"`, to: `"currentPrimary":"iori-control-postgres-2"`, want: ErrInvalidResponse},
		{name: "unversioned cluster", path: clusterPath, from: `"cnpg-rev"`, to: `"0"`, want: ErrInvalidResponse},
		{name: "recreated standby with same IP", path: podPath + topology.Standby.PodName, from: standbyUID, to: primaryUID, want: ErrInvalidResponse},
		{name: "readdressed standby", path: podPath + topology.Standby.PodName, from: topology.Standby.PodIP.String(), to: topology.Primary.PodIP.String(), want: ErrInvalidResponse},
		{name: "different namespace", path: podPath + topology.Standby.PodName, from: `"prt-iori"`, to: `"other"`, want: ErrInvalidResponse},
		{name: "standby owner missing", path: podPath + topology.Standby.PodName, from: `"controller":true`, to: `"controller":false`, want: ErrInvalidResponse},
		{name: "standby owner UID mismatch", path: podPath + topology.Standby.PodName, from: clusterUID, to: primaryUID, want: ErrInvalidResponse},
		{name: "not ready", path: podPath + topology.Standby.PodName, from: `"True"`, to: `"False"`, want: ErrInvalidResponse},
		{name: "terminating", path: podPath + topology.Standby.PodName, from: `"resourceVersion":`, to: `"deletionTimestamp":"2026-12-14T00:00:00Z","resourceVersion":`, want: ErrInvalidResponse},
		{name: "host networking", path: podPath + topology.Standby.PodName, from: `"nodeName":`, to: `"hostNetwork":true,"nodeName":`, want: ErrInvalidResponse},
		{name: "ambiguous Ready", path: podPath + topology.Standby.PodName, from: `{"type":"Ready","status":"True"}`, to: `{"type":"Ready","status":"True"},{"type":"Ready","status":"True"}`, want: ErrInvalidResponse},
		{name: "primary denied", path: podPath + topology.Primary.PodName, status: http.StatusForbidden, want: ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			objects := map[string]string{
				clusterPath: clusterJSON, podPath + topology.Primary.PodName: podJSON(topology.Primary, "primary-rev"),
				podPath + topology.Standby.PodName: podJSON(topology.Standby, "standby-rev"),
			}
			if test.from != "" {
				if !strings.Contains(objects[test.path], test.from) {
					t.Fatal("test mutation did not match the fixture")
				}
				objects[test.path] = strings.Replace(objects[test.path], test.from, test.to, 1)
			}
			_, config := testReader(t, func(w http.ResponseWriter, request *http.Request) {
				body, found := objects[request.URL.RequestURI()]
				if !found || request.Method != http.MethodGet || request.Header.Get("Authorization") != "Bearer test-reader" {
					t.Errorf("unexpected topology request: %s %s", request.Method, request.URL.RequestURI())
					http.Error(w, "invalid request", http.StatusBadRequest)
					return
				}
				if test.status != 0 && test.path == request.URL.RequestURI() {
					http.Error(w, "denied", test.status)
					return
				}
				writeJSON(w, body)
			}, nil)
			reader, err := NewWALAdmissionReader(WALAdmissionConfig{
				Origin: config.Origin, RootCAs: config.RootCAs, Credentials: config.Credentials, Timeout: config.Timeout,
				Namespace: "iory-system", Name: "iori-mvp", UID: "08f9940b-b94c-416d-9086-936640a868cf", InstallationID: "iori-mvp",
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = reader.Close() })
			transport := reader.client.Transport.(*http.Transport)
			if transport.MaxConnsPerHost != 8 || transport.MaxIdleConnsPerHost != transport.MaxConnsPerHost ||
				transport.IdleConnTimeout != 30*time.Second {
				t.Fatal("WAL snapshots must reuse the bounded Kubernetes connection pool")
			}
			var canceled atomic.Int32
			if test.overlap {
				var started atomic.Int32
				allStarted := make(chan struct{})
				reader.client.Transport = materialTestTransport(func(req *http.Request) (*http.Response, error) {
					if started.Add(1) == int32(len(objects)) {
						close(allStarted)
					}
					// Leave both sibling reads pending until the failed read cancels them.
					if test.want != nil && req.URL.Path != test.path {
						<-req.Context().Done()
						if errors.Is(req.Context().Err(), context.Canceled) {
							canceled.Add(1)
						}
						return nil, req.Context().Err()
					}
					select {
					case <-allStarted:
						return transport.RoundTrip(req)
					case <-req.Context().Done():
						return nil, req.Context().Err()
					}
				})
			}
			observed, err := reader.ObserveCNPGTopology(t.Context(), topology)
			if !errors.Is(err, test.want) {
				t.Fatalf("ObserveCNPGTopology returned %v, want %v", err, test.want)
			}
			if err == nil && observed != (walauthority.CNPGTopologyObservation{ClusterVersion: "cnpg-rev", PrimaryVersion: "primary-rev", StandbyVersion: "standby-rev"}) {
				t.Fatalf("unexpected observation: %+v", observed)
			}
			if err != nil && observed != (walauthority.CNPGTopologyObservation{}) {
				t.Fatalf("failed read returned a partial observation: %+v", observed)
			}
			if test.overlap && test.want != nil && canceled.Load() != 2 {
				t.Fatalf("failed read returned before canceling both sibling reads: %d canceled", canceled.Load())
			}
		})
	}
}
