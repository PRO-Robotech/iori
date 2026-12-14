// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/podshape"
)

const (
	provenanceNamespacePath = "/api/v1/namespaces/account-a"
	provenanceAccountPath   = "/api/v1/namespaces/account-a/serviceaccounts/app-a"
	provenancePodPath       = "/api/v1/namespaces/account-a/pods/worker-a"
	provenanceNamespace     = `{"kind":"Namespace","apiVersion":"v1","metadata":{"name":"account-a","uid":"namespace-a","resourceVersion":"16"}}`
	provenanceAccount       = `{"kind":"ServiceAccount","apiVersion":"v1","metadata":{"name":"app-a","namespace":"account-a","uid":"sa-a","resourceVersion":"24"}}`
	provenancePod           = `{"kind":"Pod","apiVersion":"v1",
	  "metadata":{"name":"worker-a","namespace":"account-a","uid":"pod-a","resourceVersion":"40",
	    "labels":{"iori.example/component":"worker"},"deletionTimestamp":null,
	    "ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"owner-a","uid":"owner-uid","controller":true}]},
	  "spec":{"serviceAccountName":"app-a"},"status":{}}`
)

type provenanceResponse struct {
	path   string
	body   string
	status int
}

func provenanceFixture() []provenanceResponse {
	return []provenanceResponse{
		{path: provenanceNamespacePath, body: provenanceNamespace},
		{path: provenanceAccountPath, body: provenanceAccount},
		{path: provenancePodPath, body: provenancePod},
		{path: provenanceAccountPath, body: provenanceAccount},
		{path: provenanceNamespacePath, body: provenanceNamespace},
	}
}

func provenanceQuery() PodProvenanceQuery {
	return PodProvenanceQuery{
		Name: "worker-a", UID: "pod-a", ServiceAccountName: "app-a", ServiceAccountUID: "sa-a",
		Owner: OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "owner-a", UID: "owner-uid", Controller: true},
	}
}

func TestGetPodProvenanceReadsPersistedOwnerAndServiceAccount(t *testing.T) {
	for _, owner := range []OwnerReference{
		provenanceQuery().Owner,
		{APIVersion: "batch/v1", Kind: "Job", Name: "owner-a", UID: "owner-uid", Controller: true},
	} {
		t.Run(owner.Kind, func(t *testing.T) {
			responses := provenanceFixture()
			query := provenanceQuery()
			query.Owner = owner
			if owner.Kind == "Job" {
				query.ResourceVersion = "40"
				responses[2].body = strings.NewReplacer("apps/v1", "batch/v1", "ReplicaSet", "Job").Replace(provenancePod)
			}
			var credentialCalls atomic.Int32
			reader, requests := provenanceReaderFixture(t, responses, func(cfg *PodProvenanceConfig) {
				cfg.Credentials = func(context.Context) (string, error) {
					credentialCalls.Add(1)
					return "test-reader", nil
				}
			})
			got, err := reader.Get(t.Context(), query)
			if err != nil || got.Pod.Name != query.Name || got.Pod.UID != query.UID || got.Pod.ResourceVersion != "40" ||
				got.Pod.ServiceAccountName != query.ServiceAccountName || got.ServiceAccountUID != query.ServiceAccountUID ||
				got.NamespaceUID != "namespace-a" || got.Controller != owner || requests.Load() != 5 || credentialCalls.Load() != 1 {
				t.Fatalf("observation = %#v, requests = %d, credentials = %d, error = %v", got, requests.Load(), credentialCalls.Load(), err)
			}
		})
	}
}

func TestCheckNodeRequiresTheCurrentUID(t *testing.T) {
	responses := []provenanceResponse{{path: "/api/v1/nodes/node-a", body: `{"kind":"Node","apiVersion":"v1","metadata":{"name":"node-a","uid":"new-uid","resourceVersion":"42"}}`}}
	reader, requests := provenanceReaderFixture(t, responses, nil)
	if err := reader.CheckNode(t.Context(), "node-a", "old-uid"); !errors.Is(err, ErrPodProvenanceMismatch) || requests.Load() != 1 {
		t.Fatalf("accepted reassigned node name: requests=%d err=%v", requests.Load(), err)
	}
	reader, requests = provenanceReaderFixture(t, responses, nil)
	if err := reader.CheckNode(t.Context(), "node-a", "new-uid"); err != nil || requests.Load() != 1 {
		t.Fatalf("current node: requests=%d err=%v", requests.Load(), err)
	}
}

func TestGetPodProvenanceRejectsLostOrChangedIdentity(t *testing.T) {
	for _, test := range []struct {
		name    string
		index   int
		from    string
		to      string
		status  int
		version ResourceVersion
		want    error
	}{
		{name: "missing Pod after admission", index: 2, status: http.StatusNotFound, want: ErrUnavailable},
		{name: "recreated Pod", index: 2, from: "pod-a", to: "pod-b", want: ErrPodProvenanceMismatch},
		{name: "wrong returned name", index: 2, from: "worker-a", to: "worker-b", want: ErrPodProvenanceMismatch},
		{name: "wrong returned namespace", index: 2, from: "account-a", to: "account-b", want: ErrPodProvenanceMismatch},
		{name: "Pod being deleted", index: 2, from: "Timestamp\":null", to: "Timestamp\":\"2026-12-05T10:30:00Z\"", want: ErrPodProvenanceMismatch},
		{name: "wrong scope label", index: 2, from: `"worker"`, to: `"other"`, want: ErrPodProvenanceMismatch},
		{name: "wrong ServiceAccount name on Pod", index: 2, from: "app-a", to: "app-b", want: ErrPodProvenanceMismatch},
		{name: "owner recreated under same name", index: 2, from: "owner-uid", to: "other-owner-uid", want: ErrPodProvenanceMismatch},
		{name: "matching reference is not a controller", index: 2, from: `"controller":true`, to: `"controller":false`, want: ErrPodProvenanceMismatch},
		{name: "wrong owner kind", index: 2, from: "ReplicaSet", to: "Deployment", want: ErrPodProvenanceMismatch},
		{name: "wrong owner type version", index: 2, from: "apps/v1", to: "apps/v1beta1", want: ErrPodProvenanceMismatch},
		{name: "missing Pod resourceVersion", index: 2, from: `"resourceVersion":"40",`, want: ErrInvalidResponse},
		{name: "unexpected Pod resourceVersion", index: 2, version: "39", want: ErrPodProvenanceMismatch},
		{name: "malformed point kind", index: 2, from: `"kind":"Pod",`, want: ErrInvalidResponse},
		{name: "wrong ServiceAccount UID beforehand", index: 1, from: "sa-a", to: "sa-b", want: ErrPodProvenanceMismatch},
		{name: "recreated ServiceAccount after Pod GET", index: 3, from: "sa-a", to: "sa-b", want: ErrPodProvenanceMismatch},
		{name: "ServiceAccount deletion starts during read", index: 3, from: `"resourceVersion":"24"`, to: `"resourceVersion":"25","deletionTimestamp":"2026-12-05T10:30:00Z"`, want: ErrPodProvenanceMismatch},
		{name: "foreign namespace beforehand", index: 0, from: "namespace-a", to: "namespace-b", want: ErrPodProvenanceMismatch},
		{name: "recreated namespace after SA GET", index: 4, from: "namespace-a", to: "namespace-b", want: ErrPodProvenanceMismatch},
	} {
		t.Run(test.name, func(t *testing.T) {
			responses := provenanceFixture()
			responses[test.index].status = test.status
			if test.from != "" {
				replaced := strings.Replace(responses[test.index].body, test.from, test.to, 1)
				if replaced == responses[test.index].body {
					t.Fatal("fixture mutation did not apply")
				}
				responses[test.index].body = replaced
			}
			query := provenanceQuery()
			query.ResourceVersion = test.version
			reader, requests := provenanceReaderFixture(t, responses, nil)
			got, err := reader.Get(t.Context(), query)
			if !errors.Is(err, test.want) || !reflect.DeepEqual(got, PodProvenance{}) || int(requests.Load()) != test.index+1 {
				t.Fatalf("observation = %#v, requests = %d, error = %v", got, requests.Load(), err)
			}
		})
	}
}

func TestGetPodProvenanceRequiresCompleteQueryBeforeReading(t *testing.T) {
	reader, requests := provenanceReaderFixture(t, nil, nil)
	for _, change := range []func(*PodProvenanceQuery){
		func(q *PodProvenanceQuery) { q.UID = "" },
		func(q *PodProvenanceQuery) { q.Name = "../worker-a" },
		func(q *PodProvenanceQuery) { q.ResourceVersion = "0" },
		func(q *PodProvenanceQuery) { q.ServiceAccountName = "app-a/other" },
		func(q *PodProvenanceQuery) { q.ServiceAccountUID = "" },
		func(q *PodProvenanceQuery) { q.Owner.UID = "" },
		func(q *PodProvenanceQuery) { q.Owner.Controller = false },
		func(q *PodProvenanceQuery) { q.Owner.APIVersion = "batch/v1" },
	} {
		query := provenanceQuery()
		change(&query)
		got, err := reader.Get(t.Context(), query)
		if !errors.Is(err, ErrInvalidPodProvenanceQuery) || !reflect.DeepEqual(got, PodProvenance{}) || requests.Load() != 0 {
			t.Fatalf("observation = %#v, requests = %d, error = %v", got, requests.Load(), err)
		}
	}
}

func TestGetPodProvenanceJoinsFinalCreateDigest(t *testing.T) {
	const uid = "ab0d28de-91a7-4ed6-8bf8-132ff9dc772b"
	admitted := strings.Replace(provenancePod, `"pod-a"`, `"`+uid+`"`, 1)
	admitted = strings.Replace(admitted, `"serviceAccountName":"app-a"`,
		`"serviceAccountName":"app-a","containers":[{"image":"registry.test/repo:v1"}]`, 1)
	digest, err := podshape.FinalCreate([]byte(admitted))
	if err != nil {
		t.Fatal(err)
	}
	persisted := strings.Replace(admitted, `"spec":{`, `"spec":{"nodeName":"worker-node",`, 1)
	query := provenanceQuery()
	query.UID, query.FinalCreateDigest = uid, digest
	for _, test := range []struct {
		name, body string
		want       error
	}{
		{name: "same admitted shape after binding", body: persisted},
		{name: "same UID with different image", body: strings.Replace(persisted, ":v1", ":v2", 1), want: ErrPodShapeMismatch},
	} {
		t.Run(test.name, func(t *testing.T) {
			responses := provenanceFixture()
			responses[2].body = test.body
			reader, _ := provenanceReaderFixture(t, responses, nil)
			observation, err := reader.Get(t.Context(), query)
			if !errors.Is(err, test.want) || (test.want == nil && (observation.TemplateDigest != digest || observation.Pod.NodeName != "worker-node")) ||
				(test.want != nil && !reflect.DeepEqual(observation, PodProvenance{})) {
				t.Fatalf("unexpected persisted shape evidence: %#v (%v)", observation, err)
			}
		})
	}
}

func provenanceReaderFixture(t *testing.T, responses []provenanceResponse, setup func(*PodProvenanceConfig)) (*PodProvenanceReader, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	reader := newProvenanceFixtureReader(t, func(w http.ResponseWriter, r *http.Request) {
		index := int(requests.Add(1)) - 1
		if index >= len(responses) || !matchesProvenanceRequest(r, responses[index].path) {
			t.Errorf("unexpected Kubernetes request %d: %s %s", index, r.Method, r.URL.RequestURI())
			http.NotFound(w, r)
			return
		}
		responses[index].write(w)
	}, setup)
	return reader, &requests
}

func matchesProvenanceRequest(r *http.Request, path string) bool {
	return r.URL.Path == path && r.URL.RawQuery == "" && r.Method == http.MethodGet &&
		r.Header.Get("Authorization") == "Bearer test-reader" && r.Header.Get("Cache-Control") == "no-cache, no-store"
}

func (response provenanceResponse) write(w http.ResponseWriter) {
	if response.status != 0 {
		w.WriteHeader(response.status)
		return
	}
	writeJSON(w, response.body)
}

func newProvenanceFixtureReader(t *testing.T, handler http.HandlerFunc, setup func(*PodProvenanceConfig)) *PodProvenanceReader {
	t.Helper()
	_, config := testReader(t, handler, nil)
	cfg := PodProvenanceConfig{Config: config, NamespaceUID: "namespace-a"}
	if setup != nil {
		setup(&cfg)
	}
	reader, err := NewPodProvenanceReader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return reader
}
