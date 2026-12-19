// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type cnpgStandbyBody struct {
	io.ReadCloser
	done chan struct{}
}

func (body cnpgStandbyBody) Close() error {
	err := body.ReadCloser.Close()
	close(body.done)
	return err
}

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
		moveStandby          bool
		lateTimeout          bool
	}{
		{name: "current topology", overlap: true},
		{name: "recreated cluster", path: clusterPath, from: clusterUID, to: standbyUID, want: ErrInvalidResponse, overlap: true},
		{name: "primary promotion pending", path: clusterPath, from: `"targetPrimary":"iori-control-postgres-1"`, to: `"targetPrimary":"iori-control-postgres-2"`, want: ErrInvalidResponse},
		{name: "wrong current primary", path: clusterPath, from: `"currentPrimary":"iori-control-postgres-1"`, to: `"currentPrimary":"iori-control-postgres-2"`, want: ErrInvalidResponse},
		{name: "unversioned cluster", path: clusterPath, from: `"cnpg-rev"`, to: `"0"`, want: ErrInvalidResponse},
		{name: "recreated standby with same IP", path: podPath + topology.Standby.PodName, from: standbyUID, to: primaryUID, want: ErrInvalidResponse},
		{name: "duplicate address", path: podPath + topology.Standby.PodName, from: topology.Standby.PodIP.String(), to: topology.Primary.PodIP.String(), want: ErrInvalidResponse},
		{name: "moved standby", moveStandby: true, want: walauthority.ErrCNPGAddressChanged},
		{name: "moved primary", path: podPath + topology.Primary.PodName, from: topology.Primary.PodIP.String(), to: "10.244.0.55", want: walauthority.ErrCNPGAddressChanged},
		{name: "moved pair", moveStandby: true, path: podPath + topology.Primary.PodName, from: topology.Primary.PodIP.String(), to: "10.244.0.55", want: walauthority.ErrCNPGAddressChanged},
		{name: "cluster read times out after moved standby", moveStandby: true, lateTimeout: true, want: ErrUnavailable},
		{name: "moved standby and throttled cluster", moveStandby: true, path: clusterPath, status: http.StatusTooManyRequests, want: ErrUnavailable},
		{name: "moved standby and unavailable primary", moveStandby: true, path: podPath + topology.Primary.PodName, status: http.StatusServiceUnavailable, want: ErrUnavailable},
		{name: "moved standby and wrong owner", moveStandby: true, path: podPath + topology.Standby.PodName, from: clusterUID, to: primaryUID, want: ErrInvalidResponse},
		{name: "moved standby and changed UID", moveStandby: true, path: podPath + topology.Standby.PodName, from: standbyUID, to: primaryUID, want: ErrInvalidResponse},
		{name: "moved standby and primary promotion", moveStandby: true, path: clusterPath, from: `"targetPrimary":"iori-control-postgres-1"`, to: `"targetPrimary":"iori-control-postgres-2"`, want: ErrInvalidResponse},
		{name: "moved standby not ready", moveStandby: true, path: podPath + topology.Standby.PodName, from: `"True"`, to: `"False"`, want: ErrInvalidResponse},
		{name: "non-unicast address", path: podPath + topology.Standby.PodName, from: topology.Standby.PodIP.String(), to: "127.0.0.1", want: ErrInvalidResponse},
		{name: "non-canonical address", path: podPath + topology.Standby.PodName, from: topology.Standby.PodIP.String(), to: "10.244.0.011", want: ErrInvalidResponse},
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
			if test.moveStandby {
				moved := topology.Standby
				moved.PodIP = netip.MustParseAddr("10.244.0.54")
				objects[podPath+moved.PodName] = podJSON(moved, "standby-moved")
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
			var timedOut atomic.Bool
			if test.lateTimeout {
				standbyRead := make(chan struct{})
				reader.client.Transport = materialTestTransport(func(req *http.Request) (*http.Response, error) {
					if req.URL.Path == clusterPath {
						select {
						case <-standbyRead:
							timedOut.Store(true)
							return nil, context.DeadlineExceeded
						case <-req.Context().Done():
							return nil, req.Context().Err()
						}
					}
					resp, err := transport.RoundTrip(req)
					if err == nil && req.URL.Path == podPath+topology.Standby.PodName {
						resp.Body = cnpgStandbyBody{ReadCloser: resp.Body, done: standbyRead}
					}
					return resp, err
				})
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
			if test.lateTimeout && !timedOut.Load() {
				t.Fatal("expected the cluster timeout only after reading the moved standby")
			}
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
