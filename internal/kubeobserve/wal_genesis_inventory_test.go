// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	testGenesisNamespace  = "prt-iori"
	testGenesisCluster    = "iori-postgres"
	testGenesisNode       = "iori-control-plane"
	testGenesisIdentity   = "7b00877559f1ac765e7797c5d89b602f2a32b4538bd7d9f582affe274ba90238"
	testGenesisCore       = "/api/v1/namespaces/" + testGenesisNamespace
	testGenesisClusterURL = "/apis/postgresql.cnpg.io/v1/namespaces/" + testGenesisNamespace + "/clusters/" + testGenesisCluster
	testGenesisPolicyURL  = "/apis/networking.k8s.io/v1/namespaces/" + testGenesisNamespace + "/networkpolicies"
	testGenesisNodeURL    = "/api/v1/nodes/" + testGenesisNode
)

type genesisTestObject = map[string]any

type genesisFixture struct {
	objects map[string]genesisTestObject
}

func genesisTestUID(i int) string {
	return fmt.Sprintf("e6c52dd7-465f-44ba-adba-4a585eb%05d", i)
}

func genesisTestMetadata(namespace, name string, uid, second int) genesisTestObject {
	return genesisTestObject{
		"name": name, "namespace": namespace, "uid": genesisTestUID(uid),
		"resourceVersion":   fmt.Sprintf("%d", 20+uid),
		"creationTimestamp": fmt.Sprintf("2026-01-20T12:00:%02dZ", second),
	}
}

func genesisObjectForTest(namespace, name, apiVersion, kind string, uid, second int, spec, status genesisTestObject) genesisTestObject {
	return genesisTestObject{
		"apiVersion": apiVersion, "kind": kind, "metadata": genesisTestMetadata(namespace, name, uid, second),
		"spec": spec, "status": status,
	}
}

func newGenesisFixture(t *testing.T) genesisFixture {
	t.Helper()
	f := genesisFixture{objects: make(map[string]genesisTestObject)}
	instances := []string{testGenesisCluster + "-1", testGenesisCluster + "-2"}
	f.objects[testGenesisClusterURL] = genesisObjectForTest(testGenesisNamespace, testGenesisCluster, cnpgGroupVersion, cnpgKind, 1, 2,
		genesisTestObject{
			"instances": 2, "storage": genesisTestObject{"storageClass": "standard", "size": "2Gi"},
			"bootstrap": genesisTestObject{"initdb": genesisTestObject{
				"database": "iori", "owner": "iori_migrate",
				"postInitApplicationSQLRefs": genesisTestObject{"configMapRefs": []genesisTestObject{
					{"name": "iori-wal-observation-sql", "key": "observation.sql"}, {"name": "iori-wal-genesis-intake", "key": "genesis.sql"},
				}},
			}},
		}, genesisTestObject{
			"currentPrimary": instances[0], "targetPrimary": instances[0], "instances": 2, "readyInstances": 2, "timelineID": 1,
			"healthyPVC": instances, "pvcCount": 2, "instanceNames": instances, "phase": "Cluster in healthy state",
			"conditions": []genesisTestObject{
				{"type": "Initialized", "status": "True", "reason": "BootstrapCompleted"},
				{"type": "Ready", "status": "True", "reason": "ClusterIsReady", "observedGeneration": 1},
			},
		},
	)
	clusterMeta := f.part(testGenesisClusterURL, "metadata")
	clusterMeta["generation"] = 1
	clusterMeta["annotations"] = genesisTestObject{genesisIntakeAnnotation: testGenesisIdentity}
	f.objects[testGenesisNodeURL] = genesisObjectForTest("", testGenesisNode, "v1", "Node", 2, 0,
		genesisTestObject{"providerID": "kind://docker/iori/iori-control-plane", "podCIDR": "10.244.0.0/24"},
		genesisTestObject{"conditions": []genesisTestObject{{"type": "Ready", "status": "True"}}},
	)
	f.part(testGenesisNodeURL, "metadata")["labels"] = genesisTestObject{"kubernetes.io/hostname": testGenesisNode}
	fence := genesisTestObject{
		"metadata": genesisTestMetadata(testGenesisNamespace, genesisFenceName, 3, 1),
		"spec": json.RawMessage(`{
			"policyTypes":["Ingress"],"podSelector":{"matchLabels":{"cnpg.io/cluster":"iori-postgres"}},
			"ingress":[
				{"ports":[{"port":5432,"protocol":"TCP"}],"from":[
					{"podSelector":{"matchLabels":{"cnpg.io/cluster":"iori-postgres"}}},
					{"podSelector":{"matchLabels":{"app.kubernetes.io/name":"iori-wal-owner","app.kubernetes.io/instance":"iori-wal-owner"}}}
				]},
				{"ports":[{"port":8000,"protocol":"TCP"}],
					"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"prt-cnpg"}}}]}
			]
		}`),
	}
	fence["metadata"].(genesisTestObject)["annotations"] = genesisTestObject{genesisIntakeAnnotation: testGenesisIdentity}
	f.objects[testGenesisPolicyURL] = genesisTestObject{
		"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicyList",
		"metadata": genesisTestObject{"resourceVersion": "100"}, "items": []genesisTestObject{fence},
	}
	for i, name := range instances {
		serial := fmt.Sprint(i + 1)
		uid := 4 + i*3
		podPath := testGenesisCore + "/pods/" + name
		claimPath := testGenesisCore + "/persistentvolumeclaims/" + name
		volumeName := "pvc-" + genesisTestUID(uid+1)
		volumePath := "/api/v1/persistentvolumes/" + volumeName
		role := []string{"primary", "replica"}[i]
		f.objects[podPath] = genesisObjectForTest(testGenesisNamespace, name, "v1", "Pod", uid, 4,
			genesisTestObject{
				"nodeName": testGenesisNode,
				"volumes": []genesisTestObject{
					{"name": "pgdata", "persistentVolumeClaim": genesisTestObject{"claimName": name}},
					{"name": "scratch-data", "emptyDir": genesisTestObject{}},
				},
				"containers": []genesisTestObject{{
					"name": "postgres", "env": []genesisTestObject{{"name": "PGDATA", "value": "/var/lib/postgresql/data/pgdata"}},
					"volumeMounts": []genesisTestObject{{"name": "pgdata", "mountPath": "/var/lib/postgresql/data"}},
				}},
			}, genesisTestObject{
				"phase": "Running", "podIP": fmt.Sprintf("10.244.0.%d", i+5), "startTime": "2026-01-20T12:00:07Z",
				"conditions": []genesisTestObject{{"type": "Ready", "status": "True"}},
			},
		)
		f.objects[claimPath] = genesisObjectForTest(testGenesisNamespace, name, "v1", "PersistentVolumeClaim", uid+1, 3,
			genesisTestObject{
				"storageClassName": "standard", "volumeMode": "Filesystem", "volumeName": volumeName,
				"accessModes": []string{"ReadWriteOnce"}, "resources": genesisTestObject{"requests": genesisTestObject{"storage": "2Gi"}},
			}, genesisTestObject{"phase": "Bound"},
		)
		f.objects[volumePath] = genesisObjectForTest("", volumeName, "v1", "PersistentVolume", uid+2, 6, genesisTestObject{
			"storageClassName": "standard", "volumeMode": "Filesystem", "persistentVolumeReclaimPolicy": "Delete",
			"accessModes": []string{"ReadWriteOnce"}, "capacity": genesisTestObject{"storage": "2Gi"},
			"claimRef": genesisTestObject{
				"apiVersion": "v1", "kind": "PersistentVolumeClaim", "name": name, "namespace": testGenesisNamespace,
				"uid": genesisTestUID(uid + 1), "resourceVersion": "42",
			},
			"hostPath": genesisTestObject{
				"path": "/var/local-path-provisioner/" + volumeName + "_" + testGenesisNamespace + "_" + name, "type": "DirectoryOrCreate",
			},
			"nodeAffinity": json.RawMessage(`{
				"required":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"kubernetes.io/hostname","operator":"In","values":["iori-control-plane"]}]}]}
			}`),
		}, genesisTestObject{"phase": "Bound"})
		f.part(volumePath, "metadata")["annotations"] = genesisTestObject{
			"pv.kubernetes.io/provisioned-by": "rancher.io/local-path", "local.path.provisioner/selected-node": testGenesisNode,
		}
		for _, path := range []string{podPath, claimPath} {
			metadata := f.part(path, "metadata")
			metadata["ownerReferences"] = []genesisTestObject{{
				"apiVersion": cnpgGroupVersion, "kind": cnpgKind, "name": testGenesisCluster, "uid": genesisTestUID(1), "controller": true,
			}}
			metadata["labels"] = genesisTestObject{
				"cnpg.io/cluster": testGenesisCluster, "cnpg.io/instanceName": name, "cnpg.io/instanceRole": role,
			}
			metadata["annotations"] = genesisTestObject{"cnpg.io/nodeSerial": serial}
		}
		f.part(podPath, "metadata", "labels")["cnpg.io/podRole"] = "instance"
		f.part(claimPath, "metadata", "labels")["cnpg.io/pvcRole"] = "PG_DATA"
		annotations := f.part(claimPath, "metadata", "annotations")
		annotations["cnpg.io/pvcStatus"] = "ready"
		annotations["pv.kubernetes.io/bind-completed"] = "yes"
		annotations["pv.kubernetes.io/bound-by-controller"] = "yes"
		annotations["volume.kubernetes.io/selected-node"] = testGenesisNode
		annotations["volume.kubernetes.io/storage-provisioner"] = "rancher.io/local-path"
	}
	return f
}

func (f genesisFixture) part(endpoint string, fields ...string) genesisTestObject {
	object := f.objects[endpoint]
	for _, field := range fields {
		object = object[field].(genesisTestObject)
	}
	return object
}

func (f genesisFixture) config(t *testing.T) KindWALGenesisInventoryConfig {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		object, ok := f.objects[r.URL.Path]
		if !ok {
			t.Errorf("unexpected GET path %q", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fixture-token" ||
			r.Header.Get("Accept") != "application/json" || r.URL.Query().Get("resourceVersion") != "" {
			t.Errorf("unexpected Kubernetes request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(object); err != nil {
			t.Errorf("encode fixture: %v", err)
		}
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return KindWALGenesisInventoryConfig{
		Origin: server.URL, RootCAs: roots, Timeout: 2 * time.Second,
		Credentials: func(context.Context) (string, error) { return "fixture-token", nil },
		Namespace:   testGenesisNamespace, ClusterName: testGenesisCluster, NodeName: testGenesisNode, IntakeIdentity: testGenesisIdentity,
	}
}

func TestReadKindWALGenesisInventoryDiscoveryAndPins(t *testing.T) {
	ctx := context.Background()
	f := newGenesisFixture(t)
	config := f.config(t)
	first, err := ReadKindWALGenesisInventory(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Topology.Valid() || first.Topology.ClusterUID != genesisTestUID(1) ||
		first.Primary.NodeUID != genesisTestUID(2) || first.Standby.NodeUID != first.Primary.NodeUID ||
		first.Primary.ClaimUID != genesisTestUID(5) || first.Standby.ClaimUID != genesisTestUID(8) ||
		first.Primary.VolumeUID != genesisTestUID(6) || first.Standby.VolumeUID != genesisTestUID(9) ||
		len(first.Digest) != 64 || len(first.FenceDigest) != 64 || first.Digest == first.FenceDigest {
		t.Fatalf("wrong initial evidence: %+v", first)
	}
	f2 := newGenesisFixture(t)
	f2.part(testGenesisClusterURL, "metadata")["resourceVersion"] = "319"
	f2.part(testGenesisNodeURL, "status")["heartbeat"] = "2026-01-20T12:12:00Z"
	f2.part(testGenesisPolicyURL, "metadata")["resourceVersion"] = "402"
	pinned := f2.config(t)
	pinned.Topology, pinned.NodeUID = first.Topology, first.Primary.NodeUID
	current, err := ReadKindWALGenesisInventory(ctx, pinned)
	if err != nil || current != first {
		t.Fatalf("pinned observation differs under status or list revision change: %+v %v", current, err)
	}
	pinned.NodeUID = genesisTestUID(91)
	if bad, err := ReadKindWALGenesisInventory(ctx, pinned); !errors.Is(err, ErrInvalidResponse) || bad != (KindWALGenesisInventory{}) {
		t.Fatalf("changed pinned node was accepted: %+v %v", bad, err)
	}
}

func TestReadKindWALGenesisInventoryRequiresTheBoundProxyFence(t *testing.T) {
	f := newGenesisFixture(t)
	config := f.config(t)
	policies := f.objects[testGenesisPolicyURL]["items"].([]genesisTestObject)
	fence := policies[0]["spec"].(json.RawMessage)
	config.OwnerWorkload = KindWALGenesisProxy
	if _, err := ReadKindWALGenesisInventory(t.Context(), config); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("the proxy accepted a standalone WAL fence: %v", err)
	}
	policies[0]["spec"] = json.RawMessage(strings.ReplaceAll(string(fence), "iori-wal-owner", "iori-proxy"))
	if _, err := ReadKindWALGenesisInventory(t.Context(), config); err != nil {
		t.Fatalf("the proxy fence could not be read: %v", err)
	}
	config.OwnerWorkload = KindWALGenesisStandalone
	if _, err := ReadKindWALGenesisInventory(t.Context(), config); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("the standalone owner accepted a proxy WAL fence: %v", err)
	}
	config.OwnerWorkload = KindWALGenesisWorkload("unrelated")
	if _, err := ReadKindWALGenesisInventory(t.Context(), config); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("unrecognized bootstrap owner was not rejected before the read: %v", err)
	}
}

func TestReadKindWALGenesisInventoryHelmSQLRefs(t *testing.T) {
	order := genesisTestObject{"name": "iori-db-order-bootstrap", "key": "application.sql"}
	observation := genesisTestObject{"name": "iori-wal-observation-sql", "key": "observation.sql"}
	genesis := genesisTestObject{"name": "iori-wal-genesis-intake", "key": "genesis.sql"}
	route := genesisTestObject{"name": "iori-vault-route-ledger-init", "key": "attempts.sql"}
	projection := genesisTestObject{"name": "iori-vault-projection-ledger-init", "key": "journal.sql"}
	fence := genesisTestObject{"name": "iori-workload-fence-init", "key": "contract.sql"}
	plan := genesisTestObject{"name": "iori-workload-plan-init", "key": "contract.sql"}
	readback := genesisTestObject{"name": "iori-workload-readback-init", "key": "contract.sql"}
	wrongReadback := genesisTestObject{"name": "iori-workload-readback-init", "key": "other.sql"}
	unknown := genesisTestObject{"name": "another-init", "key": "attempts.sql"}
	wrongKey := genesisTestObject{"name": "iori-vault-route-ledger-init", "key": "journal.sql"}
	for _, test := range []struct {
		name       string
		refs       []genesisTestObject
		secret     bool
		wantReject bool
	}{
		{name: "WAL only", refs: []genesisTestObject{observation, genesis}},
		{name: "route ledger", refs: []genesisTestObject{observation, genesis, route}},
		{name: "projection ledger", refs: []genesisTestObject{observation, genesis, projection}},
		{name: "both ledgers", refs: []genesisTestObject{observation, genesis, route, projection}},
		{name: "combined Kind profile", refs: []genesisTestObject{order, observation, genesis, route, projection, fence, plan, readback}},
		{name: "readback before plan", refs: []genesisTestObject{observation, genesis, readback, plan}, wantReject: true},
		{name: "duplicate readback", refs: []genesisTestObject{observation, genesis, plan, readback, readback}, wantReject: true},
		{name: "unapproved readback key", refs: []genesisTestObject{observation, genesis, wrongReadback}, wantReject: true},
		{name: "optional subsets", refs: []genesisTestObject{order, observation, genesis, plan}},
		{name: "missing genesis", refs: []genesisTestObject{observation, route, projection}, wantReject: true},
		{name: "ledger before genesis", refs: []genesisTestObject{observation, route, genesis}, wantReject: true},
		{name: "database order between WAL refs", refs: []genesisTestObject{observation, order, genesis}, wantReject: true},
		{name: "duplicate database order", refs: []genesisTestObject{order, order, observation, genesis}, wantReject: true},
		{name: "reordered ledgers", refs: []genesisTestObject{observation, genesis, projection, route}, wantReject: true},
		{name: "reordered workload contracts", refs: []genesisTestObject{order, observation, genesis, route, plan, fence}, wantReject: true},
		{name: "duplicate workload contract", refs: []genesisTestObject{order, observation, genesis, fence, plan, plan}, wantReject: true},
		{name: "duplicate ledger", refs: []genesisTestObject{observation, genesis, route, route}, wantReject: true},
		{name: "duplicate WAL ref", refs: []genesisTestObject{observation, genesis, genesis}, wantReject: true},
		{name: "unknown ConfigMap", refs: []genesisTestObject{observation, genesis, route, unknown}, wantReject: true},
		{name: "unrecognized key", refs: []genesisTestObject{observation, genesis, wrongKey}, wantReject: true},
		{name: "Secret ref", refs: []genesisTestObject{observation, genesis, route, projection}, secret: true, wantReject: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newGenesisFixture(t)
			refs := f.part(testGenesisClusterURL, "spec", "bootstrap", "initdb", "postInitApplicationSQLRefs")
			refs["configMapRefs"] = test.refs
			if test.secret {
				refs["secretRefs"] = []genesisTestObject{{"name": "additional-init", "key": "secrets.sql"}}
			}
			evidence, err := ReadKindWALGenesisInventory(context.Background(), f.config(t))
			if test.wantReject {
				if !errors.Is(err, ErrInvalidResponse) || evidence != (KindWALGenesisInventory{}) {
					t.Fatalf("unexpected evidence: %+v %v", evidence, err)
				}
				return
			}
			if err != nil || !evidence.Topology.Valid() {
				t.Fatalf("expected inventory evidence: %+v %v", evidence, err)
			}
		})
	}
}

func TestReadKindWALGenesisInventoryRejectsReusedOrUnfencedOrigins(t *testing.T) {
	pod := testGenesisCore + "/pods/iori-postgres-1"
	claim := testGenesisCore + "/persistentvolumeclaims/iori-postgres-1"
	pv := "/api/v1/persistentvolumes/pvc-" + genesisTestUID(5)
	cases := []struct {
		name  string
		alter func(genesisFixture)
	}{
		{"changed cluster intake", func(f genesisFixture) {
			f.part(testGenesisClusterURL, "metadata", "annotations")[genesisIntakeAnnotation] = strings.Repeat("a", 64)
		}},
		{"edited cluster spec", func(f genesisFixture) {
			f.part(testGenesisClusterURL, "metadata")["generation"] = 2
		}},
		{"recovery bootstrap", func(f genesisFixture) {
			f.part(testGenesisClusterURL, "spec")["bootstrap"] = genesisTestObject{"recovery": genesisTestObject{"source": "old"}}
		}},
		{"logical import after initdb", func(f genesisFixture) {
			f.part(testGenesisClusterURL, "spec", "bootstrap", "initdb")["import"] = genesisTestObject{"source": "old"}
		}},
		{"missing genesis SQL reference", func(f genesisFixture) {
			f.part(testGenesisClusterURL, "spec", "bootstrap", "initdb")["postInitApplicationSQLRefs"] = genesisTestObject{}
		}},
		{"CNPG not ready", func(f genesisFixture) {
			f.part(testGenesisClusterURL, "status")["readyInstances"] = 1
		}},
		{"unknown primary owner", func(f genesisFixture) {
			f.part(pod, "metadata")["ownerReferences"].([]genesisTestObject)[0]["uid"] = genesisTestUID(11)
		}},
		{"foreign PGDATA claim", func(f genesisFixture) {
			f.part(pod, "spec")["volumes"].([]genesisTestObject)[0]["persistentVolumeClaim"] = genesisTestObject{"claimName": "old"}
		}},
		{"separate standby node", func(f genesisFixture) {
			f.part(testGenesisCore+"/pods/iori-postgres-2", "spec")["nodeName"] = "another-node"
		}},
		{"foreign node provider", func(f genesisFixture) {
			f.part(testGenesisNodeURL, "spec")["providerID"] = "aws:///us-west-2a/i-123"
		}},
		{"pre-existing claim", func(f genesisFixture) {
			f.part(claim, "metadata")["creationTimestamp"] = "2026-01-20T12:00:00Z"
		}},
		{"snapshot source", func(f genesisFixture) {
			f.part(claim, "spec")["dataSource"] = genesisTestObject{"kind": "VolumeSnapshot", "name": "old"}
		}},
		{"clone reference", func(f genesisFixture) {
			f.part(claim, "spec")["dataSourceRef"] = genesisTestObject{"kind": "PersistentVolumeClaim", "name": "old"}
		}},
		{"pre-existing volume", func(f genesisFixture) {
			f.part(pv, "metadata")["creationTimestamp"] = "2026-01-20T12:00:02Z"
		}},
		{"foreign claim reference", func(f genesisFixture) {
			f.part(pv, "spec", "claimRef")["uid"] = genesisTestUID(11)
		}},
		{"custom provisioner folder", func(f genesisFixture) {
			f.part(pv, "spec", "hostPath")["path"] = "/var/local-path-provisioner/old"
		}},
		{"additional volume source", func(f genesisFixture) {
			f.part(pv, "spec")["local"] = genesisTestObject{"path": "/old"}
		}},
		{"loose volume affinity", func(f genesisFixture) {
			f.part(pv, "spec")["nodeAffinity"] = json.RawMessage(`{"required":{"nodeSelectorTerms":[{}]}}`)
		}},
		{"fence created after bootstrap", func(f genesisFixture) {
			f.objects[testGenesisPolicyURL]["items"].([]genesisTestObject)[0]["metadata"].(genesisTestObject)["creationTimestamp"] = "2026-01-20T12:00:04Z"
		}},
		{"additional open ingress on standby", func(f genesisFixture) {
			f.addPolicy(json.RawMessage(`{"podSelector":{"matchExpressions":[{"key":"cnpg.io/instanceRole","operator":"In","values":["replica"]}]},"ingress":[{}]}`))
		}},
		{"additional open ingress through NotIn on missing key", func(f genesisFixture) {
			f.addPolicy(json.RawMessage(`{"podSelector":{"matchExpressions":[{"key":"absent-key","operator":"NotIn","values":["skip"]}]},"ingress":[{}]}`))
		}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			f := newGenesisFixture(t)
			test.alter(f)
			evidence, err := ReadKindWALGenesisInventory(context.Background(), f.config(t))
			if !errors.Is(err, ErrInvalidResponse) || evidence != (KindWALGenesisInventory{}) {
				t.Fatalf("unexpected evidence: %+v %v", evidence, err)
			}
		})
	}
}

func (f genesisFixture) addPolicy(spec json.RawMessage) {
	policies := f.objects[testGenesisPolicyURL]
	policies["items"] = append(policies["items"].([]genesisTestObject), genesisTestObject{
		"metadata": genesisTestMetadata(testGenesisNamespace, "other-policy", 10, 1), "spec": spec,
	})
}

func TestReadKindWALGenesisInventoryFenceRevision(t *testing.T) {
	ctx := context.Background()
	first, err := ReadKindWALGenesisInventory(ctx, newGenesisFixture(t).config(t))
	if err != nil {
		t.Fatal(err)
	}
	f := newGenesisFixture(t)
	f.addPolicy(json.RawMessage(`{"podSelector":{"matchLabels":{"nonempty-label":"unrelated"}},"policyTypes":["Ingress"],"ingress":[{}]}`))
	f.objects[testGenesisPolicyURL]["items"].([]genesisTestObject)[0]["metadata"].(genesisTestObject)["resourceVersion"] = "revised.201"
	current, err := ReadKindWALGenesisInventory(ctx, f.config(t))
	if err != nil || current.Digest != first.Digest || current.FenceDigest == first.FenceDigest {
		t.Fatalf("wrong behavior for fence revision and unrelated policy: %+v %v", current, err)
	}
}
