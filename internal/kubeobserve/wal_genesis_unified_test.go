// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const (
	unifiedIntakeURL    = testGenesisCore + "/configmaps/" + kindWALIntakeName
	unifiedAdmissionURL = "/apis/" + walAdmissionGroupVersion + "/namespaces/prt-iori/waladmissions/iori-mvp"
)

func unifiedFixtureOwnership(meta genesisTestObject) {
	meta["labels"] = map[string]string{"app.kubernetes.io/managed-by": "Helm"}
	meta["annotations"] = map[string]string{
		"meta.helm.sh/release-name": "iori", "meta.helm.sh/release-namespace": testGenesisNamespace,
		genesisIntakeAnnotation: testGenesisIdentity,
	}
}

func unifiedFixtureAdmission() genesisTestObject {
	record := genesisObjectForTest(testGenesisNamespace, "iori-mvp", walAdmissionGroupVersion, walAdmissionKind, 30, 0,
		genesisTestObject{"version": 1, "installationId": "iori-mvp", "profile": "kind-single-node", "generation": "0", "active": false}, nil)
	meta := record["metadata"].(genesisTestObject)
	meta["generation"] = 1
	unifiedFixtureOwnership(meta)
	return record
}

func TestUnifiedWALGenesisSealsOnlyOriginalNamedIntake(t *testing.T) {
	for _, tc := range []struct {
		name                                                       string
		lostResponse, changedUID, foreignAdmission, staleAdmission bool
		writes                                                     int
		want                                                       error
	}{
		{name: "seal and restart", writes: 1},
		{name: "lost reply confirmed by read", lostResponse: true, writes: 1},
		{name: "replacement ConfigMap", changedUID: true, writes: 1, want: ErrUnavailable},
		{name: "foreign admission", foreignAdmission: true, want: ErrInvalidResponse},
		{name: "stale admission during PUT", staleAdmission: true, writes: 1, want: ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			intake := KindWALIntake{JSON: `{"sample":"data only"}`, AdmissionUID: genesisTestUID(30),
				AdmissionVersion: "50", Identity: strings.Repeat("f", 64)}
			record := unifiedFixtureAdmission()
			if tc.foreignAdmission {
				record["metadata"].(genesisTestObject)["annotations"].(map[string]string)["meta.helm.sh/release-name"] = "other"
			}
			input := genesisObjectForTest(testGenesisNamespace, kindWALIntakeName, "v1", "ConfigMap", 31, 0, nil, nil)
			delete(input, "spec")
			delete(input, "status")
			unifiedFixtureOwnership(input["metadata"].(genesisTestObject))

			var mu sync.Mutex
			var writes int
			_, config := testReader(t, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch {
				case r.Method == http.MethodGet && r.URL.Path == unifiedAdmissionURL:
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(record)
				case r.Method == http.MethodGet && r.URL.Path == unifiedIntakeURL:
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(input)
				case r.Method == http.MethodPut && r.URL.Path == unifiedIntakeURL:
					writes++
					var put genesisTestObject
					if err := json.NewDecoder(r.Body).Decode(&put); err != nil {
						t.Errorf("decode PUT: %v", err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					meta := put["metadata"].(genesisTestObject)
					if meta["uid"] != genesisTestUID(31) || meta["resourceVersion"] != "51" || put["immutable"] != true ||
						len(put["data"].(genesisTestObject)) != 4 {
						t.Error("PUT did not preserve the original ConfigMap and seal data only")
					}
					if tc.staleAdmission {
						w.WriteHeader(http.StatusConflict)
						return
					}
					meta["resourceVersion"] = "52"
					if tc.changedUID {
						meta["uid"] = genesisTestUID(32)
					}
					input = put
					if tc.lostResponse {
						conn, _, err := http.NewResponseController(w).Hijack()
						if err != nil {
							t.Errorf("drop reply: %v", err)
							return
						}
						_ = conn.Close()
					}
				default:
					t.Errorf("unexpected Kubernetes request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}, nil)
			cfg := WALAdmissionConfig{Origin: config.Origin, RootCAs: config.RootCAs, Credentials: config.Credentials,
				Timeout: config.Timeout, Namespace: testGenesisNamespace, Name: "iori-mvp", InstallationID: "iori-mvp",
				Profile: walauthority.ProfileKindSingleNode}
			got, err := ReadKindWALIntake(ctx, cfg, testGenesisIdentity, func(_ context.Context, closed ClosedWALBootstrap) (KindWALIntake, error) {
				if closed.UID != intake.AdmissionUID || closed.ResourceVersion != intake.AdmissionVersion {
					t.Fatalf("received wrong generation-zero receipt: %+v", closed)
				}
				return intake, nil
			})
			if !errors.Is(err, tc.want) || (err == nil && got != intake) {
				t.Fatalf("seal = %v, %v, expected %v", got, err, tc.want)
			}
			if tc.want == nil {
				got, err := ReadKindWALIntake(ctx, cfg, testGenesisIdentity, nil)
				if err != nil || got != intake {
					t.Fatalf("restart could not read original intake: %v", err)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if writes != tc.writes {
				t.Fatalf("writes = %d, want %d", writes, tc.writes)
			}
		})
	}
}

func TestUnifiedWALAdmissionPersistsOriginalPlacementInCAS(t *testing.T) {
	record := unifiedFixtureAdmission()
	topology := walauthority.CNPGTopology{Namespace: testGenesisNamespace, ClusterName: testGenesisCluster,
		ClusterUID: genesisTestUID(40),
		Primary: walauthority.CNPGInstance{PodName: testGenesisCluster + "-1", PodUID: genesisTestUID(41),
			PeerIdentity: walauthority.PeerIdentity("cnpg-" + genesisTestUID(41)), PodIP: netip.MustParseAddr("10.244.0.10")},
		Standby: walauthority.CNPGInstance{PodName: testGenesisCluster + "-2", PodUID: genesisTestUID(42),
			PeerIdentity: walauthority.PeerIdentity("cnpg-" + genesisTestUID(42)), PodIP: netip.MustParseAddr("10.244.0.11")},
	}
	placement := KindWALPlacement{Topology: topology, Placement: walauthority.KindCNPGPlacement{
		NodeName: testGenesisNode, NodeUID: genesisTestUID(43),
		Primary: walauthority.KindCNPGVolume{ClaimUID: genesisTestUID(44), VolumeName: "pvc-" + genesisTestUID(44), VolumeUID: genesisTestUID(45)},
		Standby: walauthority.KindCNPGVolume{ClaimUID: genesisTestUID(46), VolumeName: "pvc-" + genesisTestUID(46), VolumeUID: genesisTestUID(47)},
	}}
	candidate := walauthority.Admission{
		InstallationID: "iori-mvp", Profile: walauthority.ProfileKindSingleNode, Generation: 1, Active: true,
		Primary: store.Primary{NodeName: testGenesisCluster, SystemIdentifier: "111", Timeline: "00000001",
			ServerAddress: topology.Primary.PodIP.String(), SynchronousStandbyNames: `FIRST 1 ("iori-postgres-2")`, FSYNC: true, FullPageWrites: true},
		PrimaryPeerIdentity: topology.Primary.PeerIdentity, GenesisIntakeIdentity: strings.Repeat("f", 64),
		Standby: walauthority.StandbyAdmission{
			ApplicationName: topology.Standby.PodName, Channel: "_cnpg_iori_postgres_2", PeerIdentity: topology.Standby.PeerIdentity},
	}
	var mu sync.Mutex
	puts := 0
	_, config := testReader(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != unifiedAdmissionURL {
			t.Errorf("unexpected Kubernetes request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodPut {
			puts++
			if err := json.NewDecoder(r.Body).Decode(&record); err != nil {
				t.Errorf("decode CAS: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			meta := record["metadata"].(genesisTestObject)
			if meta["uid"] != genesisTestUID(30) || meta["resourceVersion"] != "50" {
				t.Error("publication does not pin original UID and resourceVersion")
			}
			meta["resourceVersion"] = "51"
			meta["generation"] = 2
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(record)
	}, nil)
	cfg := WALAdmissionConfig{Origin: config.Origin, RootCAs: config.RootCAs, Credentials: config.Credentials,
		Timeout: config.Timeout, Namespace: testGenesisNamespace, Name: "iori-mvp", InstallationID: "iori-mvp",
		Profile: walauthority.ProfileKindSingleNode, UID: genesisTestUID(30)}
	initial := ClosedWALBootstrap{Namespace: cfg.Namespace, Name: cfg.Name, InstallationID: cfg.InstallationID,
		Profile: cfg.Profile, UID: cfg.UID, ResourceVersion: "50", Generation: "0"}

	wrong := placement
	wrong.Placement.Primary.VolumeUID = topology.Primary.PodUID
	if _, err := PublishInitialKindWALAdmission(t.Context(), cfg, initial, candidate, testGenesisIdentity, wrong); err == nil {
		t.Fatal("publication accepted a conflicting volume identity")
	}
	revision, err := PublishInitialKindWALAdmission(t.Context(), cfg, initial, candidate, testGenesisIdentity, placement)
	if err != nil || revision != "51" {
		t.Fatalf("publish = %q, %v", revision, err)
	}
	recovered, revision, err := ReadPublishedKindWALPlacement(t.Context(), cfg, initial, candidate.GenesisIntakeIdentity, testGenesisIdentity)
	if err != nil || recovered != placement || revision != "51" {
		t.Fatalf("placement did not recover from the original CAS: %q, %v", revision, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if puts != 1 {
		t.Fatalf("publication wrote %d times", puts)
	}
}

func unifiedJobBootstrapRefs() []genesisSQLRef {
	return []genesisSQLRef{
		{"iori-db-order-bootstrap", "application.sql"},
		{"iori-wal-observation-sql", "observation.sql"},
		{"iori-wal-genesis-sql", "genesis.sql"},
		{"iori-vault-route-ledger-init", "attempts.sql"},
		{"iori-vault-projection-ledger-init", "journal.sql"},
		{"iori-job-ledger-init", "contract.sql"},
		{"iori-job-migration-init", "contract.sql"},
		{"iori-job-plan-init", "contract.sql"},
		{"iori-job-pod-reader-init", "contract.sql"},
		{"iori-workload-fence-init", "contract.sql"},
		{"iori-workload-plan-init", "contract.sql"},
		{"iori-workload-readback-init", "contract.sql"},
		{"iori-job-issuance-init", "contract.sql"},
	}
}

func TestUnifiedJobBootstrapSQLIsAnOrderedUnit(t *testing.T) {
	refs := unifiedJobBootstrapRefs()
	if !validGenesisSQLRefs(refs, true) {
		t.Fatal("rejected the installed native Job profile")
	}
	legacy := slices.Clone(refs)
	legacy[2].Name = "iori-wal-genesis-intake"
	if validGenesisSQLRefs(legacy, false) {
		t.Fatal("accepted Job SQL outside the unified installation")
	}
	for i, ref := range refs {
		if !strings.HasPrefix(ref.Name, "iori-job-") {
			continue
		}
		t.Run(ref.Name, func(t *testing.T) {
			wrongKey := slices.Clone(refs)
			wrongKey[i].Key = "other.sql"
			swapped := slices.Clone(refs)
			swapped[i-1], swapped[i] = swapped[i], swapped[i-1]
			for reason, test := range map[string][]genesisSQLRef{
				"missing":     slices.Delete(slices.Clone(refs), i, i+1),
				"duplicate":   slices.Insert(slices.Clone(refs), i, ref),
				"reordered":   swapped,
				"foreign key": wrongKey,
			} {
				if validGenesisSQLRefs(test, true) {
					t.Errorf("accepted %s", reason)
				}
			}
		})
	}
}

func TestUnifiedWALGenesisPinsClusterBeforeBootstrapAndValidatesLivePlacement(t *testing.T) {
	for _, tc := range []struct {
		name       string
		controller bool
		nativeJobs bool
		change     func(genesisFixture)
	}{
		{name: "closed then ready"},
		{name: "controller is the initial database peer", controller: true},
		{name: "controller with all native Job contracts", controller: true, nativeJobs: true},
		{name: "proxy cannot also be the initial controller peer", controller: true, change: func(f genesisFixture) {
			fence := f.part(testGenesisPolicyURL + "/" + genesisFenceName)
			fence["spec"] = json.RawMessage(strings.ReplaceAll(string(fence["spec"].(json.RawMessage)), "iori-controller", "iori-proxy"))
		}},
		{name: "metrics cannot reach SQL", controller: true, change: func(f genesisFixture) {
			fence := f.part(testGenesisPolicyURL + "/" + genesisFenceName)
			fence["spec"] = json.RawMessage(strings.ReplaceAll(string(fence["spec"].(json.RawMessage)), "9187", "5432"))
		}},
		{name: "foreign metrics namespace", change: func(f genesisFixture) {
			fence := f.part(testGenesisPolicyURL + "/" + genesisFenceName)
			fence["spec"] = json.RawMessage(strings.ReplaceAll(string(fence["spec"].(json.RawMessage)), "prt-observability", "foreign"))
		}},
		{name: "different SQL reference", change: func(f genesisFixture) {
			initdb := f.part(testGenesisClusterURL, "spec", "bootstrap", "initdb", "postInitApplicationSQLRefs")
			initdb["configMapRefs"].([]genesisTestObject)[1]["name"] = "untrusted-script"
		}},
		{name: "optional marker projection", change: func(f genesisFixture) {
			f.part(testGenesisClusterURL, "spec")["projectedVolumeTemplate"] = json.RawMessage(`{
				"defaultMode":292,"sources":[{"configMap":{"name":"iori-wal-genesis-intake","optional":true,
				"items":[{"key":"intake.json","path":"iori-wal-genesis/intake.json"}]}}]}`)
		}},
		{name: "later writer fence", change: func(f genesisFixture) {
			f.part(testGenesisPolicyURL+"/"+genesisFenceName, "metadata")["creationTimestamp"] = "2026-01-20T12:00:03Z"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGenesisFixture(t)
			unifiedFixtureOwnership(f.part(testGenesisClusterURL, "metadata"))
			spec := f.part(testGenesisClusterURL, "spec")
			spec["enableSuperuserAccess"] = false
			spec["certificates"] = json.RawMessage(`{"serverCASecret":"iori-postgres-ca","clientCASecret":"iori-postgres-ca",
				"serverTLSSecret":"tls-iori-postgres-server","replicationTLSSecret":"tls-iori-postgres-replication-client"}`)
			spec["projectedVolumeTemplate"] = json.RawMessage(`{"defaultMode":292,"sources":[{"configMap":{
				"name":"iori-wal-genesis-intake","items":[{"key":"intake.json","path":"iori-wal-genesis/intake.json"}]}}]}`)
			bootstrap := f.part(testGenesisClusterURL, "spec", "bootstrap", "initdb")
			bootstrap["secret"] = genesisTestObject{"name": "iori-cnpg-owner"}
			bootstrap["postInitApplicationSQLRefs"].(genesisTestObject)["configMapRefs"].([]genesisTestObject)[1]["name"] = "iori-wal-genesis-sql"
			if tc.nativeJobs {
				bootstrap["postInitApplicationSQLRefs"].(genesisTestObject)["configMapRefs"] = unifiedJobBootstrapRefs()
			}
			fence := f.part(testGenesisPolicyURL)["items"].([]genesisTestObject)[0]
			fence["apiVersion"], fence["kind"] = genesisNetworkVersion, "NetworkPolicy"
			unifiedFixtureOwnership(fence["metadata"].(genesisTestObject))
			publisher := "iori-proxy"
			if tc.controller {
				publisher = "iori-controller"
			}
			original := strings.ReplaceAll(string(fence["spec"].(json.RawMessage)), "iori-wal-owner", publisher)
			fence["spec"] = json.RawMessage(original[:strings.LastIndex(original, "]")] + `,
				{"ports":[{"port":9187,"protocol":"TCP"}],"from":[
					{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"prt-observability"}},
					"podSelector":{"matchLabels":{"app.kubernetes.io/name":"vmagent","app.kubernetes.io/instance":"iori-observability",
						"app.kubernetes.io/component":"monitoring","app.kubernetes.io/part-of":"iori-observability","managed-by":"vm-operator"}}}
				]}]}`)
			f.objects[testGenesisPolicyURL+"/"+genesisFenceName] = fence
			if tc.change != nil {
				tc.change(f)
			}
			config := f.config(t)
			config.UnifiedInstallation = true
			config.OwnerWorkload = KindWALGenesisProxy
			config.AssignmentController = tc.controller
			uid, err := ReadInitialKindWALGenesisCluster(t.Context(), config)
			if tc.change != nil {
				if err == nil {
					t.Fatal("accepted invalid native Kind bootstrap")
				}
				return
			}
			if err != nil || uid != genesisTestUID(1) {
				t.Fatalf("preadmission Cluster = %q, %v", uid, err)
			}
			config.ClusterUID = uid
			inventory, err := ReadKindWALGenesisInventory(t.Context(), config)
			if err != nil || inventory.Topology.ClusterUID != uid || !inventory.Enrollment().Placement.Valid() {
				t.Fatalf("live placement rejected: %v", err)
			}
			config.ClusterUID = genesisTestUID(50)
			if _, err := ReadKindWALGenesisInventory(t.Context(), config); err == nil {
				t.Fatal("accepted replacement Cluster after capturing original intake")
			}
		})
	}
}
