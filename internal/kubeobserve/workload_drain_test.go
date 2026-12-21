// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func TestReadWorkloadDrainRejectsRemainingPodsAndOwnerChanges(t *testing.T) {
	for _, tc := range []struct {
		name, pod    string
		replicas     bool
		changeDeploy bool
		wantDrain    bool
	}{
		{name: "empty and stable", wantDrain: true},
		{name: "running old Pod", pod: fixturePod},
		{name: "terminating old Pod", pod: strings.Replace(fixturePod, `"deletionTimestamp":null`, `"deletionTimestamp":"2026-12-02T15:30:00Z"`, 1)},
		{name: "ReplicaSet still wants a Pod", replicas: true},
		{name: "Deployment changed after the inventory", changeDeploy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs := retirementReplicaSetFixture
			if tc.replicas {
				rs = strings.Replace(rs, `"replicas":0`, `"replicas":1`, 1)
			}
			reader, _ := testReader(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Query().Has("resourceVersion") {
					t.Errorf("drain used a non-current read: %s %s", r.Method, r.URL.RequestURI())
				}
				switch r.URL.Path {
				case "/apis/apps/v1/namespaces/account-a/replicasets":
					writeJSON(w, retirementReplicaSetListBody("list-10", "", rs))
				case "/api/v1/namespaces/account-a/pods":
					writeJSON(w, listBody("list-11", "", tc.pod))
				default:
					t.Errorf("unexpected Kubernetes request %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}, nil)
			reads := 0
			state, err := readWorkloadDrain(t.Context(), reader, func(context.Context) (workloadfence.ObjectState, error) {
				reads++
				current := workloadfence.ObjectState{Object: workloadfence.Object{UID: "deploy-uid"}, ResourceVersion: "dep-1"}
				if tc.changeDeploy && reads == 2 {
					current.ResourceVersion = "dep-2"
				}
				return current, nil
			})
			if tc.wantDrain != (err == nil) || tc.wantDrain != (state.ResourceVersion != "") {
				t.Fatalf("drain=%+v err=%v, want drain=%t", state, err, tc.wantDrain)
			}
		})
	}
}

func TestVerifyOrdinaryDrainDigestBracketsZeroTemplateAndInventory(t *testing.T) {
	const container = `{"name":"app","image":"example.test/app:v1","command":["/launcher","serve"]}`
	const template = `{"metadata":{"labels":` + installationFenceLabels + `},"spec":{` +
		`"containers":[` + container + `],"serviceAccountName":"` + installationFenceApplication + `"}}`
	deployment := strings.NewReplacer(
		`"resourceVersion":"31"`, `"resourceVersion":"31","generation":4`,
		`"`+WorkloadCommandAnnotation+`":"none"`, `"`+WorkloadCommandAnnotation+`":"`+testFenceCommand+`"`,
		`"spec":{"serviceAccountName"`, `"spec":{"dnsPolicy":"ClusterFirst","containers":[`+container+`],"serviceAccountName"`,
	).Replace(installationFenceDeployment)
	deployment = strings.TrimSuffix(deployment, "}") + `,"status":{"observedGeneration":4,"replicas":0}}`
	labels := strings.Trim(installationFenceLabels, "{}")
	replicaSet := strings.NewReplacer("account-a", installationFenceAccount, `"iori.example/component":"worker"`, labels,
		`"name":"worker","uid":"deploy-uid"`, `"name":"`+installationFenceEnvironment+`","uid":"deployment-a"`,
	).Replace(retirementReplicaSetFixture)
	pod := strings.NewReplacer("account-a", installationFenceAccount, `"iori.example/component":"worker"`, labels).Replace(routedPod("old-pod"))
	digest, err := OrdinaryTemplateDigest([]byte(template))
	if err != nil {
		t.Fatal(err)
	}
	key, object := installationFenceScope()
	expected := workloadfence.ObjectState{
		Object: object, Gate: testFenceGateOpen, Command: testFenceCommand, ResourceVersion: "31", ServiceAccountUID: "sa-a",
	}
	const rsPath = "/apis/apps/v1/namespaces/" + installationFenceAccount + "/replicasets"
	const podPath = "/api/v1/namespaces/" + installationFenceAccount + "/pods"
	for _, tc := range []struct {
		name                  string
		modifyOpen, modifyEnd string
		wrongDigest           bool
		zeroDigest            bool
		changeReplicaSet      bool
		remainingPod          bool
		want                  error
		requests              int32
	}{
		{name: "complete reconciled zero state", requests: 11},
		{name: "empty digest", zeroDigest: true, want: ErrInvalidConfig},
		{name: "different template digest", wrongDigest: true, want: workloadfence.ErrStale, requests: 3},
		{name: "stale Kubernetes status", modifyOpen: `"observedGeneration":3,"replicas":0`, want: workloadfence.ErrStale, requests: 3},
		{name: "live Kubernetes replica", modifyOpen: `"observedGeneration":4,"replicas":1`, want: workloadfence.ErrStale, requests: 3},
		{name: "remaining Pod", remainingPod: true, want: workloadfence.ErrUnavailable, requests: 6},
		{name: "changed ReplicaSet after Pod LIST", changeReplicaSet: true, want: workloadfence.ErrUnavailable, requests: 7},
		{name: "changed template after Pod LIST", modifyEnd: "different-command", want: workloadfence.ErrUnavailable, requests: 10},
		{name: "changed Deployment resource version after Pod LIST", modifyEnd: "32", want: workloadfence.ErrUnavailable, requests: 11},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, after := installationFenceResponses(), installationFenceResponses()
			before[1].body, after[1].body = deployment, deployment
			if tc.modifyOpen != "" {
				before[1].body = strings.Replace(deployment, `"observedGeneration":4,"replicas":0`, tc.modifyOpen, 1)
			}
			switch tc.modifyEnd {
			case "different-command":
				after[1].body = strings.Replace(deployment, `"serve"`, `"different-command"`, 1)
			case "32":
				after[1].body = strings.Replace(deployment, `"resourceVersion":"31"`, `"resourceVersion":"32"`, 1)
			}
			last := replicaSet
			if tc.changeReplicaSet {
				last = strings.Replace(replicaSet, "rs-004", "rs-005", 1)
			}
			pods := listBody("pods-11", "")
			if tc.remainingPod {
				pods = listBody("pods-11", "", pod)
			}
			inventory := []provenanceResponse{
				{path: rsPath, body: retirementReplicaSetListBody("rs-10", "", replicaSet)},
				{path: podPath, body: pods},
				{path: rsPath, body: retirementReplicaSetListBody("rs-12", "", last)},
			}
			replies := slices.Concat(before, inventory, after)
			var requests atomic.Int32
			_, cfg := testReader(t, func(w http.ResponseWriter, r *http.Request) {
				index := int(requests.Add(1)) - 1
				if index >= len(replies) {
					t.Errorf("unexpected request %s", r.URL.RequestURI())
					http.NotFound(w, r)
					return
				}
				reply := replies[index]
				if reply.path == rsPath || reply.path == podPath {
					query := r.URL.Query()
					if r.Method != http.MethodGet || r.URL.Path != reply.path || r.Header.Get("Authorization") != "Bearer test-reader" ||
						query.Get("labelSelector") != installationWorkloadEnvironmentLabel+"="+installationFenceEnvironment ||
						query.Get("limit") != "64" || len(query) != 2 {
						t.Errorf("unexpected inventory request %s %s", r.Method, r.URL.RequestURI())
					}
				} else {
					checkWorkloadFenceRequest(t, r, http.MethodGet, reply.path)
				}
				writeJSON(w, reply.body)
			}, nil)
			reader, err := NewProfileIdentityReader(ProfileIdentityConfig{
				ClusterID: object.ClusterID, Origin: cfg.Origin, RootCAs: cfg.RootCAs, Credentials: cfg.Credentials, Timeout: cfg.Timeout,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(reader.InstallationFenceReader().CloseIdleConnections)
			requestedDigest := digest
			if tc.wrongDigest {
				requestedDigest[0] ^= 1
			}
			if tc.zeroDigest {
				requestedDigest = [sha256.Size]byte{}
			}
			err = reader.VerifyOrdinaryDrainDigest(t.Context(), key, expected, requestedDigest)
			if !errors.Is(err, tc.want) || requests.Load() != tc.requests {
				t.Fatalf("drain = %v after %d requests, want %v after %d requests", err, requests.Load(), tc.want, tc.requests)
			}
		})
	}
}
