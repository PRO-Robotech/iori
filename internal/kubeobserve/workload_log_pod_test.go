// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/podshape"
)

func TestWorkloadLogPodListConfirmsCrashLoopAndRejectsSubstitution(t *testing.T) {
	const uid UID = "233c968a-5c29-4174-8039-f3a5487dccae"
	const created = "2026-12-20T10:00:00Z"
	const base = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"worker-a","namespace":"account-a","uid":"` + string(uid) + `",
		"labels":{"iori.example/component":"worker"},"ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"rs-a","uid":"owner-a","controller":true}]},
		"spec":{"serviceAccountName":"app-a","containers":[{"name":"app","image":"fixture:approved"}]}}`
	digest, err := podshape.FinalCreate([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal([]byte(base), &object); err != nil {
		t.Fatal(err)
	}
	delete(object, "kind")
	delete(object, "apiVersion")
	meta := object["metadata"].(map[string]any)
	meta["creationTimestamp"], meta["resourceVersion"] = created, "row-10"
	object["status"] = json.RawMessage(`{"phase":"Running","conditions":[{"type":"Ready","status":"False"}],
		"containerStatuses":[{"name":"app","ready":false,"restartCount":12,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}`)
	object["spec"].(map[string]any)["nodeName"] = "node-a"
	item, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	reader, _ := testReader(t, func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query(); r.Method != "GET" || r.URL.Path != "/api/v1/namespaces/account-a/pods" ||
			q.Get("limit") != "2" || q.Get("fieldSelector") != "metadata.name=worker-a" || q.Get("labelSelector") != selectKey+"="+selectValue {
			t.Error("read did not use the namespaced, name-filtered Pod LIST")
		}
		writeJSON(w, listBody(initialVersion, "", string(item)))
	}, nil)
	query := PodProvenanceQuery{UID: uid, Name: "worker-a", ServiceAccountName: "app-a", ServiceAccountUID: "sa-a",
		Owner: OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "rs-a", UID: "owner-a", Controller: true}, FinalCreateDigest: digest}
	want, _ := time.Parse(time.RFC3339, created)
	if got, err := reader.ReadWorkloadLogPod(t.Context(), query); err != nil || !got.Equal(want) {
		t.Fatalf("unready Pod with proven birth = %v, %v", got, err)
	}
	for _, test := range []struct {
		name, from, to string
		fail           error
	}{
		{"different UID", string(uid), "c09d1f11-f400-4aba-a5cd-fe42c0084a72", ErrPodProvenanceMismatch},
		{"different namespace", `"account-a"`, `"account-b"`, ErrPodProvenanceMismatch},
		{"different ReplicaSet", `"owner-a"`, `"owner-b"`, ErrPodProvenanceMismatch},
		{"changed shape", `"fixture:approved"`, `"fixture:replaced"`, ErrPodShapeMismatch},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := strings.Replace(string(item), test.from, test.to, 1)
			if _, err := decodeWorkloadLogPod([]byte(listBody(initialVersion, "", bad)), reader, query); !errors.Is(err, test.fail) {
				t.Fatalf("unverified Pod read = %v, want %v", err, test.fail)
			}
		})
	}
}
