// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

const retirementReplicaSetFixture = `{
	"metadata":{"name":"rs-a","namespace":"account-a","uid":"uid-a","resourceVersion":"rs-004",
		"labels":{"iori.example/component":"worker","pod-template-hash":"hash-a"},
		"ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"worker","uid":"deploy-uid","controller":true}]},
	"spec":{"replicas":0}
}`

func TestRetirementReplicaSetsAtZeroUsesCompleteSnapshots(t *testing.T) {
	second := strings.NewReplacer("rs-a", "rs-b", "uid-a", "uid-b").Replace(retirementReplicaSetFixture)
	const continuation = "opaque+page/="
	type response struct {
		body, wantToken string
	}
	replies := []response{
		{retirementReplicaSetListBody("list-10", continuation, retirementReplicaSetFixture), ""},
		{retirementReplicaSetListBody("list-10", "", second), continuation},
		{retirementReplicaSetListBody("list-21", "", second, retirementReplicaSetFixture), ""},
		{retirementReplicaSetListBody("list-22", "", second, strings.Replace(retirementReplicaSetFixture, "rs-004", "rs-024", 1)), ""},
		{retirementReplicaSetListBody("list-23", ""), ""},
	}
	var calls atomic.Int32
	reader, _ := testReader(t, func(w http.ResponseWriter, r *http.Request) {
		call := int(calls.Add(1))
		if call > len(replies) {
			t.Errorf("unexpected LIST request %d", call)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply := replies[call-1]
		query := r.URL.Query()
		if r.Method != http.MethodGet || r.URL.Path != "/apis/apps/v1/namespaces/account-a/replicasets" ||
			r.Header.Get("Authorization") != "Bearer test-reader" || r.Header.Get("Cache-Control") != "no-cache, no-store" ||
			query.Get("labelSelector") != "iori.example/component=worker" || query.Get("limit") != "64" ||
			query.Get("continue") != reply.wantToken || query.Has("continue") != (reply.wantToken != "") ||
			query.Has("resourceVersion") || query.Has("resourceVersionMatch") {
			t.Errorf("LIST escaped the installed read scope: %s %s", r.Method, r.URL.RequestURI())
		}
		writeJSON(w, reply.body)
	}, nil)
	var digests []string
	for range 4 {
		digest, err := reader.ownedReplicaSetsAtZero(t.Context(), "deploy-uid")
		if err != nil || digest == "" {
			t.Fatalf("digest %q, error %v", digest, err)
		}
		digests = append(digests, digest)
	}
	if calls.Load() != 5 || digests[0] != digests[1] || digests[1] == digests[2] || digests[2] == digests[3] {
		t.Fatalf("LIST calls = %d, digests = %v", calls.Load(), digests)
	}
}

func TestRetirementReplicaSetsAtZeroRejectsUncertainOrActiveWorkload(t *testing.T) {
	second := strings.NewReplacer("rs-a", "rs-b", "uid-a", "uid-b").Replace(retirementReplicaSetFixture)
	page := func(item string) string { return retirementReplicaSetListBody("list-10", "", item) }
	for _, tc := range []struct {
		name, reply string
		status      int
		want        error
	}{
		{name: "still wants a replica", reply: page(strings.Replace(second, `"replicas":0`, `"replicas":1`, 1)), want: ErrUnavailable},
		{name: "missing desired replicas", reply: page(strings.Replace(second, `"replicas":0`, "", 1))},
		{name: "duplicate desired replicas", reply: page(strings.Replace(second, `"replicas":0`, `"replicas":1,"replicas":0`, 1))},
		{name: "foreign namespace", reply: page(strings.Replace(second, "account-a", "account-b", 1))},
		{name: "foreign labels", reply: page(strings.Replace(second, `"worker","pod-template-hash"`, `"foreign","pod-template-hash"`, 1))},
		{name: "foreign deployment UID", reply: page(strings.Replace(second, "deploy-uid", "foreign-uid", 1))},
		{name: "wrong owner kind", reply: page(strings.Replace(second, "Deployment", "StatefulSet", 1))},
		{name: "wrong owner API version", reply: page(strings.Replace(second, "apps/v1", "apps/v1beta1", 1))},
		{name: "missing controller owner", reply: page(strings.Replace(second, `"controller":true`, `"controller":false`, 1))},
		{name: "duplicate ReplicaSet", reply: page(retirementReplicaSetFixture)},
		{name: "different collection snapshot", reply: retirementReplicaSetListBody("list-11", "", second)},
		{name: "duplicate continuation", reply: retirementReplicaSetListBody("list-10", "next", second)},
		{name: "forbidden", status: http.StatusForbidden, want: ErrUnavailable},
		{name: "expired", status: http.StatusGone, want: ErrExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			reader, _ := testReader(t, func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					writeJSON(w, retirementReplicaSetListBody("list-10", "next", retirementReplicaSetFixture))
					return
				}
				if tc.status != 0 {
					w.WriteHeader(tc.status)
					return
				}
				writeJSON(w, tc.reply)
			}, nil)
			want := tc.want
			if want == nil {
				want = ErrInvalidResponse
			}
			digest, err := reader.ownedReplicaSetsAtZero(t.Context(), "deploy-uid")
			if digest != "" || !errors.Is(err, want) || calls.Load() != 2 {
				t.Fatalf("partial digest %q, error %v, requests %d, want error %v and 2 requests", digest, err, calls.Load(), want)
			}
		})
	}
}

func retirementReplicaSetListBody(version, token string, items ...string) string {
	return fmt.Sprintf(`{"kind":"ReplicaSetList","apiVersion":"apps/v1","metadata":{"resourceVersion":%q,"continue":%q},"items":[%s]}`,
		version, token, strings.Join(items, ","))
}
