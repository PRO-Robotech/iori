// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"net/http"
	"strings"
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
