// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const (
	testKindPrimaryPod   = testGenesisCore + "/pods/" + testGenesisCluster + "-1"
	testKindStandbyPod   = testGenesisCore + "/pods/" + testGenesisCluster + "-2"
	testKindPrimaryClaim = testGenesisCore + "/persistentvolumeclaims/" + testGenesisCluster + "-1"
	testKindStandbyClaim = testGenesisCore + "/persistentvolumeclaims/" + testGenesisCluster + "-2"
)

func kindCNPGEnrollmentForTest() (walauthority.CNPGTopology, walauthority.KindCNPGPlacement) {
	return walauthority.CNPGTopology{
			Namespace: testGenesisNamespace, ClusterName: testGenesisCluster, ClusterUID: genesisTestUID(1),
			Primary: walauthority.CNPGInstance{
				PeerIdentity: walauthority.PeerIdentity("cnpg-" + genesisTestUID(4)), PodUID: genesisTestUID(4),
				PodName: testGenesisCluster + "-1", PodIP: netip.MustParseAddr("10.244.0.5"),
			},
			Standby: walauthority.CNPGInstance{
				PeerIdentity: walauthority.PeerIdentity("cnpg-" + genesisTestUID(7)), PodUID: genesisTestUID(7),
				PodName: testGenesisCluster + "-2", PodIP: netip.MustParseAddr("10.244.0.6"),
			},
		}, walauthority.KindCNPGPlacement{
			NodeName: testGenesisNode, NodeUID: genesisTestUID(2),
			Primary: walauthority.KindCNPGVolume{ClaimUID: genesisTestUID(5), VolumeName: "pvc-" + genesisTestUID(5), VolumeUID: genesisTestUID(6)},
			Standby: walauthority.KindCNPGVolume{ClaimUID: genesisTestUID(8), VolumeName: "pvc-" + genesisTestUID(8), VolumeUID: genesisTestUID(9)},
		}
}

func kindCNPGReaderForTest(t *testing.T, profile walauthority.Profile, namespace string, handler http.HandlerFunc) *WALAdmissionReader {
	t.Helper()
	_, config := testReader(t, handler, nil)
	reader, err := NewWALAdmissionReader(WALAdmissionConfig{
		Origin: config.Origin, RootCAs: config.RootCAs, Credentials: config.Credentials, Timeout: config.Timeout,
		Namespace: namespace, Name: "iori-mvp", UID: genesisTestUID(10), InstallationID: "iori-mvp", Profile: profile,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	return reader
}

func TestResolveKindCNPGTopologyReadsFreshExactObjects(t *testing.T) {
	enrolled, placement := kindCNPGEnrollmentForTest()
	primaryVolume := "/api/v1/persistentvolumes/" + placement.Primary.VolumeName
	standbyVolume := "/api/v1/persistentvolumes/" + placement.Standby.VolumeName
	paths := []string{testGenesisClusterURL, testKindPrimaryPod, testKindStandbyPod, testGenesisNodeURL,
		testKindPrimaryClaim, primaryVolume, testKindStandbyClaim, standbyVolume}
	for _, test := range []struct{ name, primaryIP, standbyIP string }{
		{"unchanged", "10.244.0.5", "10.244.0.6"},
		{"both addresses changed", "10.244.0.33", "10.244.0.29"},
		{"only standby changed", "10.244.0.5", "10.244.0.29"},
		{"only primary changed", "10.244.0.33", "10.244.0.6"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newGenesisFixture(t)
			delete(fixture.objects, testGenesisPolicyURL)
			fixture.part(testKindPrimaryPod, "status")["podIP"] = test.primaryIP
			fixture.part(testKindStandbyPod, "status")["podIP"] = test.standbyIP
			fixture.part(testGenesisClusterURL, "status")["instanceNames"] = []string{enrolled.Standby.PodName, enrolled.Primary.PodName}
			for _, path := range paths {
				fixture.part(path, "metadata")["resourceVersion"] = "live:" + path
			}
			var lock sync.Mutex
			counts := make(map[string]int)
			allStarted := make(chan struct{})
			reader := kindCNPGReaderForTest(t, walauthority.ProfileKindSingleNode, enrolled.Namespace, func(w http.ResponseWriter, r *http.Request) {
				object, found := fixture.objects[r.URL.RequestURI()]
				if !found || r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer test-reader" ||
					r.Header.Get("Accept") != "application/json" || r.Header.Get("Cache-Control") != "no-cache, no-store" {
					t.Errorf("unexpected Kubernetes request %s %s", r.Method, r.URL)
					http.Error(w, "unexpected request", http.StatusBadRequest)
					return
				}
				lock.Lock()
				counts[r.URL.Path]++
				if counts[r.URL.Path] == 1 && len(counts) == len(paths) {
					close(allStarted)
				}
				lock.Unlock()
				select {
				case <-allStarted:
					w.Header().Set("Content-Type", "application/json")
					if err := json.NewEncoder(w).Encode(object); err != nil {
						t.Errorf("encode fixture: %v", err)
					}
				case <-r.Context().Done():
				}
			})
			var credentialReads atomic.Int32
			credential := reader.config.Credentials
			reader.config.Credentials = func(ctx context.Context) (string, error) {
				credentialReads.Add(1)
				if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > maxKindCNPGReadTime {
					t.Error("Kind Kubernetes reads require a bounded context")
				}
				return credential(ctx)
			}
			resolved, observation, err := reader.ResolveKindCNPGTopology(t.Context(), enrolled, placement)
			want := enrolled
			want.Primary.PodIP = netip.MustParseAddr(test.primaryIP)
			want.Standby.PodIP = netip.MustParseAddr(test.standbyIP)
			wantObservation := walauthority.KindCNPGObservation{
				CNPGTopologyObservation: walauthority.CNPGTopologyObservation{
					ClusterVersion: "live:" + testGenesisClusterURL, PrimaryVersion: "live:" + testKindPrimaryPod, StandbyVersion: "live:" + testKindStandbyPod,
				},
				NodeVersion: "live:" + testGenesisNodeURL, PrimaryClaimVersion: "live:" + testKindPrimaryClaim,
				StandbyClaimVersion: "live:" + testKindStandbyClaim, PrimaryVolumeVersion: "live:" + primaryVolume, StandbyVolumeVersion: "live:" + standbyVolume,
			}
			if err != nil || resolved != want || observation != wantObservation {
				t.Fatalf("resolved %+v with observation %+v and error %v, want %+v and %+v", resolved, observation, err, want, wantObservation)
			}
			if credentialReads.Load() != 1 {
				t.Fatalf("resolved with %d credential reads", credentialReads.Load())
			}
			lock.Lock()
			defer lock.Unlock()
			for _, path := range paths {
				if counts[path] != 1 {
					t.Errorf("expected one GET of %s, got %d", path, counts[path])
				}
			}
		})
	}
}

func TestResolveKindCNPGTopologyRejectsUnprovenObjects(t *testing.T) {
	enrolled, placement := kindCNPGEnrollmentForTest()
	primaryVolume := "/api/v1/persistentvolumes/" + placement.Primary.VolumeName
	standbyVolume := "/api/v1/persistentvolumes/" + placement.Standby.VolumeName
	for _, test := range []struct {
		name, path, section, key string
		value                    any
	}{
		{"recreated Cluster", testGenesisClusterURL, "metadata", "uid", genesisTestUID(21)},
		{"terminating Cluster", testGenesisClusterURL, "metadata", "deletionTimestamp", "2026-01-20T12:00:12Z"},
		{"promotion target", testGenesisClusterURL, "status", "targetPrimary", enrolled.Standby.PodName},
		{"different current primary", testGenesisClusterURL, "status", "currentPrimary", enrolled.Standby.PodName},
		{"third desired instance", testGenesisClusterURL, "spec", "instances", 3},
		{"third actual instance", testGenesisClusterURL, "status", "instances", 3},
		{"one ready instance", testGenesisClusterURL, "status", "readyInstances", 1},
		{"unexpected instance name", testGenesisClusterURL, "status", "instanceNames", []string{enrolled.Primary.PodName, testGenesisCluster + "-3"}},
		{"recreated primary with same IP", testKindPrimaryPod, "metadata", "uid", genesisTestUID(22)},
		{"recreated standby with same IP", testKindStandbyPod, "metadata", "uid", genesisTestUID(23)},
		{"wrong namespace", testKindStandbyPod, "metadata", "namespace", "other"},
		{"terminating Pod", testKindStandbyPod, "metadata", "deletionTimestamp", "2026-01-20T12:00:12Z"},
		{"wrong controller", testKindStandbyPod, "metadata", "ownerReferences", []genesisTestObject{{
			"apiVersion": cnpgGroupVersion, "kind": cnpgKind, "name": testGenesisCluster, "uid": genesisTestUID(21), "controller": true,
		}}},
		{"wrong role", testKindStandbyPod, "metadata", "labels", genesisTestObject{
			"cnpg.io/cluster": testGenesisCluster, "cnpg.io/instanceName": enrolled.Standby.PodName,
			"cnpg.io/podRole": "instance", "cnpg.io/instanceRole": "primary",
		}},
		{"not ready", testKindStandbyPod, "status", "conditions", []genesisTestObject{{"type": "Ready", "status": "False"}}},
		{"ambiguous Ready", testKindStandbyPod, "status", "conditions", []genesisTestObject{{"type": "Ready", "status": "True"}, {"type": "Ready", "status": "True"}}},
		{"pending Pod", testKindStandbyPod, "status", "phase", "Pending"},
		{"host network", testKindStandbyPod, "spec", "hostNetwork", true},
		{"different node", testKindStandbyPod, "spec", "nodeName", "other-control-plane"},
		{"missing data mount", testKindStandbyPod, "spec", "volumes", []genesisTestObject{{"name": "scratch-data", "emptyDir": genesisTestObject{}}}},
		{"wrong data mount", testKindStandbyPod, "spec", "volumes", []genesisTestObject{{
			"name": "pgdata", "persistentVolumeClaim": genesisTestObject{"claimName": enrolled.Primary.PodName},
		}}},
		{"overlapping addresses", testKindStandbyPod, "status", "podIP", enrolled.Primary.PodIP.String()},
		{"IP outside PodCIDR", testKindStandbyPod, "status", "podIP", "10.244.1.29"},
		{"multicast IP", testKindStandbyPod, "status", "podIP", "224.0.0.13"},
		{"loopback IP", testKindStandbyPod, "status", "podIP", "127.0.0.1"},
		{"mapped IP", testKindStandbyPod, "status", "podIP", "::ffff:10.244.0.6"},
		{"noncanonical IP", testKindStandbyPod, "status", "podIP", "10.244.0.029"},
		{"recreated Node", testGenesisNodeURL, "metadata", "uid", genesisTestUID(24)},
		{"terminating Node", testGenesisNodeURL, "metadata", "deletionTimestamp", "2026-01-20T12:00:12Z"},
		{"other Node provider", testGenesisNodeURL, "spec", "providerID", "aws://docker/iori/iori-control-plane"},
		{"not ready Node", testGenesisNodeURL, "status", "conditions", []genesisTestObject{{"type": "Ready", "status": "False"}}},
		{"recreated primary Claim", testKindPrimaryClaim, "metadata", "uid", genesisTestUID(25)},
		{"recreated standby Claim", testKindStandbyClaim, "metadata", "uid", genesisTestUID(26)},
		{"terminating Claim", testKindStandbyClaim, "metadata", "deletionTimestamp", "2026-01-20T12:00:12Z"},
		{"unbound Claim", testKindStandbyClaim, "status", "phase", "Pending"},
		{"standby Claim attached to primary Volume", testKindStandbyClaim, "spec", "volumeName", placement.Primary.VolumeName},
		{"recreated primary Volume", primaryVolume, "metadata", "uid", genesisTestUID(27)},
		{"recreated standby Volume", standbyVolume, "metadata", "uid", genesisTestUID(28)},
		{"terminating Volume", standbyVolume, "metadata", "deletionTimestamp", "2026-01-20T12:00:12Z"},
		{"unbound Volume", standbyVolume, "status", "phase", "Available"},
		{"changed Volume storage path", standbyVolume, "spec", "hostPath", genesisTestObject{"path": "/var/local-path-provisioner/other", "type": "DirectoryOrCreate"}},
		{"empty observation version", standbyVolume, "metadata", "resourceVersion", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newGenesisFixture(t)
			fixture.part(test.path, test.section)[test.key] = test.value
			config := fixture.config(t)
			reader, err := NewWALAdmissionReader(WALAdmissionConfig{
				Origin: config.Origin, RootCAs: config.RootCAs, Credentials: config.Credentials, Timeout: config.Timeout,
				Namespace: enrolled.Namespace, Name: "iori-mvp", UID: genesisTestUID(10), InstallationID: "iori-mvp", Profile: walauthority.ProfileKindSingleNode,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = reader.Close() })
			resolved, observation, err := reader.ResolveKindCNPGTopology(t.Context(), enrolled, placement)
			if !errors.Is(err, ErrInvalidResponse) || resolved != (walauthority.CNPGTopology{}) || observation != (walauthority.KindCNPGObservation{}) {
				t.Fatalf("expected an invalid response and no partial result, got %+v, %+v, %v", resolved, observation, err)
			}
		})
	}
}

func TestResolveKindCNPGTopologyRejectsWrongScope(t *testing.T) {
	enrolled, placement := kindCNPGEnrollmentForTest()
	for _, test := range []struct {
		name, namespace string
		profile         walauthority.Profile
		change          func(*walauthority.CNPGTopology, *walauthority.KindCNPGPlacement)
	}{
		{name: "default production", namespace: enrolled.Namespace},
		{name: "explicit production", namespace: enrolled.Namespace, profile: walauthority.ProfileProduction},
		{name: "other namespace", namespace: "other", profile: walauthority.ProfileKindSingleNode},
		{name: "unenrolled placement", namespace: enrolled.Namespace, profile: walauthority.ProfileKindSingleNode,
			change: func(_ *walauthority.CNPGTopology, p *walauthority.KindCNPGPlacement) {
				*p = walauthority.KindCNPGPlacement{}
			}},
		{name: "wrong instance serial", namespace: enrolled.Namespace, profile: walauthority.ProfileKindSingleNode,
			change: func(topology *walauthority.CNPGTopology, _ *walauthority.KindCNPGPlacement) {
				topology.Standby.PodName = topology.ClusterName + "-3"
			}},
		{name: "reused enrollment identity", namespace: enrolled.Namespace, profile: walauthority.ProfileKindSingleNode,
			change: func(topology *walauthority.CNPGTopology, p *walauthority.KindCNPGPlacement) {
				p.NodeUID = topology.ClusterUID
			}},
	} {
		t.Run(test.name, func(t *testing.T) {
			topology, pins := enrolled, placement
			if test.change != nil {
				test.change(&topology, &pins)
			}
			reader := kindCNPGReaderForTest(t, test.profile, test.namespace, func(w http.ResponseWriter, r *http.Request) {
				t.Errorf("invalid scope attempted %s %s", r.Method, r.URL)
				http.Error(w, "unexpected request", http.StatusBadRequest)
			})
			reader.config.Credentials = func(context.Context) (string, error) {
				t.Error("invalid scope attempted to read a credential")
				return "test-reader", nil
			}
			resolved, observation, err := reader.ResolveKindCNPGTopology(t.Context(), topology, pins)
			if !errors.Is(err, ErrInvalidConfig) || resolved != (walauthority.CNPGTopology{}) || observation != (walauthority.KindCNPGObservation{}) {
				t.Fatalf("expected invalid configuration and no partial result, got %+v, %+v, %v", resolved, observation, err)
			}
		})
	}
}

func TestResolveKindCNPGTopologyFailsClosedWhenAPIUnavailable(t *testing.T) {
	enrolled, placement := kindCNPGEnrollmentForTest()
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			fixture := newGenesisFixture(t)
			reader := kindCNPGReaderForTest(t, walauthority.ProfileKindSingleNode, enrolled.Namespace, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.RequestURI() == testKindStandbyPod {
					http.Error(w, "unavailable", status)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(fixture.objects[r.URL.Path])
			})
			resolved, observation, err := reader.ResolveKindCNPGTopology(t.Context(), enrolled, placement)
			if !errors.Is(err, ErrUnavailable) || resolved != (walauthority.CNPGTopology{}) || observation != (walauthority.KindCNPGObservation{}) {
				t.Fatalf("expected unavailable and no partial result, got %+v, %+v, %v", resolved, observation, err)
			}
		})
	}
}
