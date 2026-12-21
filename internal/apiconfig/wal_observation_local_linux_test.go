//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

func TestWALLocalPublicationExchange(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	const serverURI = "spiffe://test.local/wal-owner"
	const callerURI = "spiffe://test.local/wal-caller"
	identity := effectTestCertificate(t, dir, ca, caKey, "wal-server", serverURI, x509.ExtKeyUsageServerAuth, 1840)
	pair, err := identity.Load()
	if err != nil {
		t.Fatal(err)
	}
	peerPin := sha256.Sum256(pair.Certificates[0].Leaf.RawSubjectPublicKeyInfo)
	clientIdentity := orderAdmissionTestClientPair(t, dir, ca, caKey, "wal-client", callerURI, 1841)
	socketDir, err := os.MkdirTemp("", "iori-wal-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	socket := filepath.Join(socketDir, "api", "controller.sock")
	for _, tc := range []struct {
		port  string
		proxy bool
	}{{":8443", false}, {":10443", true}} {
		t.Run(tc.port, func(t *testing.T) {
			raw := fmt.Sprintf(`{"version":1,"installationId":"iori-mvp","profile":"kind-single-node","timeout":"1s",
				"localController":true,"callerUri":%q,"listen":{"address":%q,"certificateFile":%q,"keyFile":%q,"clientCAFile":%q}}`,
				callerURI, tc.port, identity.CertificateFile, identity.KeyFile, ca)
			path := writeFile(t, dir, "wal-api.json", []byte(raw), 0600)
			if _, _, err := openWALListener(t.Context(), path, !tc.proxy, socket); err == nil {
				t.Fatal("local WAL listener was accepted for the wrong port")
			}
			server, release, err := openWALListener(t.Context(), path, tc.proxy, socket)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := release(); err != nil {
					t.Error(err)
				}
			})
			for _, extra := range []string{`"controllerObservations":false`, `"controllerObservations":true`,
				`"postgres":{}`, `"kubernetes":{}`, `"kindInstallation":{}`, `"quorum":{}`} {
				bad := writeFile(t, dir, "bad-api.json", []byte(raw[:len(raw)-1]+","+extra+"}"), 0600)
				_, closeBad, badErr := openWALListener(t.Context(), bad, tc.proxy, filepath.Join(socketDir, "bad", "controller.sock"))
				if badErr == nil {
					_ = closeBad()
					t.Fatalf("local WAL listener accepted %s", extra)
				}
				if !strings.Contains(badErr.Error(), "local Kind WAL API") {
					t.Fatalf("local WAL listener rejected %s for the wrong reason: %v", extra, badErr)
				}
			}
			listener := effectTestListener(t)
			effectTestServe(t, server, listener)
			config := walauthority.Config{
				InstallationID: "iori-mvp", Profile: walauthority.ProfileKindSingleNode, Origin: "https://" + listener.Addr().String(),
				PeerURI: serverURI, PeerSPKISHA256: peerPin, RootCAs: pair.RootCAs, ClientCertificate: clientIdentity, Timeout: 2 * time.Second,
			}
			client, err := walauthority.New(config)
			if err != nil {
				t.Fatal(err)
			}
			fixture := &walInstallationFixture{primary: store.Primary{
				NodeName: "iori-postgres-1", SystemIdentifier: "17883400170142569411", Timeline: "0000000A", ServerAddress: "10.1.2.3",
				SynchronousStandbyNames: `FIRST 1 ("iori-postgres-2")`, FSYNC: true, FullPageWrites: true,
			}}
			fixture.active.Store(true)
			live, cancel := context.WithCancel(t.Context())
			defer cancel()
			observe, closeBackend, err := walauthority.NewKindObservationController(live, config.InstallationID, walObservationTimeout,
				func(context.Context) (walauthority.AdmissionReader, walauthority.StreamObserver, func() error, error) {
					return fixture, fixture, func() error { return nil }, nil
				})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := closeBackend(); err != nil {
					t.Error(err)
				}
			})
			ready := effectTestListener(t)
			worker := make(chan error, 1)
			var block atomic.Bool
			started, canceled := make(chan struct{}, 1), make(chan struct{}, 1)
			go func() {
				worker <- runLocalWALObservationWorker(live, socket, ready, func(call context.Context, request []byte) ([]byte, error) {
					if block.Load() {
						started <- struct{}{}
						<-call.Done()
						canceled <- struct{}{}
						return nil, call.Err()
					}
					return observe(call, request)
				})
			}()
			conn, err := net.DialTimeout("tcp", ready.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
			approval, err := client.Open(t.Context(), fixture.primary)
			if err != nil || approval.Generation != 23 {
				t.Fatalf("local WAL opening: %#v, %v", approval, err)
			}
			boundary := store.WALBoundary{Primary: fixture.primary, InsertLSN: "B/10"}
			if err := client.Confirm(t.Context(), approval, boundary); err != nil {
				t.Fatalf("local WAL confirmation: %v", err)
			}
			otherConfig := config
			otherConfig.InstallationID = "other-installation"
			other, err := walauthority.New(otherConfig)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := other.Open(t.Context(), fixture.primary); err == nil {
				t.Fatal("local WAL API accepted another installation")
			}
			block.Store(true)
			call, stopCall := context.WithCancel(t.Context())
			defer stopCall()
			request := make(chan error, 1)
			go func() { _, err := client.Open(call, fixture.primary); request <- err }()
			select {
			case <-started:
			case <-time.After(3 * time.Second):
				t.Fatal("worker did not receive the one-shot request")
			}
			stopCall()
			select {
			case <-canceled:
			case <-time.After(3 * time.Second):
				t.Fatal("worker did not observe request cancellation")
			}
			if err := <-request; err == nil {
				t.Fatal("canceled request received an approval")
			}
			cancel()
			select {
			case err := <-worker:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("worker shutdown: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("worker outlived controller cancellation")
			}
			if conn, err := net.DialTimeout("tcp", ready.Addr().String(), time.Second); err == nil {
				_ = conn.Close()
				t.Fatal("TCP readiness outlived the controller")
			}
			if _, err := client.Open(t.Context(), fixture.primary); err == nil {
				t.Fatal("API granted WAL approval with the controller unavailable")
			}
		})
	}
}

func TestWALLocalObserverBindsGenesis(t *testing.T) {
	const dir = localKindWALObserverMount + "/"
	const admissionUID = "a53cafb7-fcac-42c6-8f8d-6e18bff46c32"
	const clusterUID = "b53cafb7-fcac-42c6-8f8d-6e18bff46c32"
	const primaryUID = "10000000-0000-4000-8000-000000000001"
	const standbyUID = "10000000-0000-4000-8000-000000000002"
	for _, unified := range []bool{false, true} {
		t.Run(fmt.Sprint("unified=", unified), func(t *testing.T) {
			genesis := genesisConfig{InstallationID: "iori-mvp", Namespace: "prt-iori", Admission: "iori-mvp",
				Cluster: "iori-postgres", NodeName: "iori-control-plane", Origin: "https://kubernetes.default.svc"}
			kube := walOwnerKubernetes{Origin: genesis.Origin, CAFile: dir + "kube-ca.crt", TokenFile: dir + "token",
				Namespace: genesis.Namespace, Name: genesis.Admission, UID: admissionUID}
			profile := map[string]any{"version": 1, "installationId": genesis.InstallationID, "profile": "kind-single-node", "timeout": "3s"}
			postgres := map[string]any{"maxReplyAge": "30s", "cnpgServerCertificateFile": dir + "postgres-server.crt",
				"cnpgReplicationCertificateFile": dir + "postgres-replication.crt"}
			primary, standby := "primary", "standby"
			intakeCluster := ""
			if unified {
				genesis.TemplateIdentity = "sha256:" + strings.Repeat("a", 64)
				genesis.OwnerWorkload = kubeobserve.KindWALGenesisProxy
				kube.UID, intakeCluster = "", clusterUID
				profile["kindInstallation"] = walOwnerKindInstallation{TemplateIdentity: genesis.TemplateIdentity, Cluster: genesis.Cluster, NodeName: genesis.NodeName}
			} else {
				primary, standby = "cnpg-"+primaryUID, "cnpg-"+standbyUID
				postgres["cnpg"] = walauthority.CNPGTopology{Namespace: genesis.Namespace, ClusterName: genesis.Cluster, ClusterUID: clusterUID,
					Primary: walauthority.CNPGInstance{PeerIdentity: walauthority.PeerIdentity(primary), PodName: genesis.Cluster + "-1", PodUID: primaryUID, PodIP: netip.MustParseAddr("10.1.2.3")},
					Standby: walauthority.CNPGInstance{PeerIdentity: walauthority.PeerIdentity(standby), PodName: genesis.Cluster + "-2", PodUID: standbyUID, PodIP: netip.MustParseAddr("10.1.2.4")}}
				postgres["kindPlacement"] = walauthority.KindCNPGPlacement{NodeName: genesis.NodeName, NodeUID: "10000000-0000-4000-8000-000000000003",
					Primary: walauthority.KindCNPGVolume{ClaimUID: "10000000-0000-4000-8000-000000000004", VolumeName: "pvc-10000000-0000-4000-8000-000000000004", VolumeUID: "10000000-0000-4000-8000-000000000005"},
					Standby: walauthority.KindCNPGVolume{ClaimUID: "10000000-0000-4000-8000-000000000006", VolumeName: "pvc-10000000-0000-4000-8000-000000000006", VolumeUID: "10000000-0000-4000-8000-000000000007"}}
			}
			peers := map[string]map[string]string{
				primary: {"dsnFile": dir + "primary.dsn", "caFile": dir + "postgres-ca.crt"},
				standby: {"dsnFile": dir + "standby.dsn", "caFile": dir + "postgres-ca.crt"},
			}
			postgres["peers"] = peers
			profile["kubernetes"], profile["postgres"] = kube, postgres
			fixture := protectedFixtureDir(t)
			load := func() (localKindWALObserver, error) {
				raw, err := json.Marshal(profile)
				if err != nil {
					t.Fatal(err)
				}
				return loadLocalKindWALObserver(writeFile(t, fixture, "observer.json", raw, 0600), genesis)
			}
			config, err := load()
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := genesis.freshIntake(kubeobserve.ClosedWALBootstrap{UID: admissionUID, ResourceVersion: "7"}, intakeCluster)
			if err != nil {
				t.Fatal(err)
			}
			pinned, err := decodeGenesisJSON[genesisIntake]([]byte(receipt.JSON))
			if err != nil {
				t.Fatal(err)
			}
			backend, err := config.bind(genesis, pinned)
			if err != nil || backend.expectedIntake == nil || *backend.expectedIntake != pinned || backend.assignmentController {
				t.Fatalf("observer was not bound to local genesis: %v", err)
			}
			pinned.InstallationID = "other-installation"
			if _, err := config.bind(genesis, pinned); err == nil {
				t.Fatal("observer accepted an intake from a different installation")
			}
			for _, key := range []string{"callerUri", "allowedCallers", "listen"} {
				profile[key] = "legacy-owner-field"
				if _, err := load(); err == nil {
					t.Fatalf("observer accepted serving field %s", key)
				}
				delete(profile, key)
			}
			profile["installationId"] = "other-installation"
			if _, err := load(); err == nil {
				t.Fatal("observer accepted the wrong installation ID")
			}
			profile["installationId"] = genesis.InstallationID
			if !unified {
				kube.UID = "a53cafb7-fcac-42c6-8f8d-6e18bff46c33"
				profile["kubernetes"] = kube
				mismatch, err := load()
				if err != nil {
					t.Fatal(err)
				}
				pinned.InstallationID = genesis.InstallationID
				if _, err := mismatch.bind(genesis, pinned); err == nil {
					t.Fatal("observer accepted another WALAdmission UID")
				}
			}
			peers[primary]["dsnFile"] = dir + "standby.dsn"
			if _, err := load(); err == nil {
				t.Fatal("observer accepted the standby DSN for the primary")
			}
		})
	}
}
