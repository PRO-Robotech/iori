// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	profileNamespace = `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"account-a","uid":"namespace-a","resourceVersion":"16"},"status":{"phase":"Active"}}`
	profileSA404     = `{"apiVersion":"v1","kind":"Status","status":"Failure","reason":"NotFound","code":404,"details":{"kind":"serviceaccounts","name":"app-a"}}`
	profileNS404     = `{"apiVersion":"v1","kind":"Status","status":"Failure","reason":"NotFound","code":404,"details":{"kind":"namespaces","name":"account-a"}}`
)

func TestProfileIdentityChecksExactLiveServerVersion(t *testing.T) {
	const expected = "v1.34.13+k3s1"
	reader, requests, credentials := profileIdentityFixture(t, []provenanceResponse{
		{path: "/version", body: `{"gitVersion":"v1.34.13+k3s1"}`},
		{path: "/version", body: `{"gitVersion":"v1.34.13+k3s2"}`},
		{path: "/version", status: http.StatusForbidden},
	})
	if err := reader.VerifyServerVersion(t.Context(), expected); err != nil {
		t.Fatalf("exact server version: %v", err)
	}
	if err := reader.VerifyServerVersion(t.Context(), expected); !errors.Is(err, ErrProfileIdentityMismatch) {
		t.Fatalf("changed server version: %v", err)
	}
	if err := reader.VerifyServerVersion(t.Context(), expected); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unavailable server version: %v", err)
	}
	if requests.Load() != 3 || credentials.Load() != 3 {
		t.Fatalf("server version was not checked with the current credential for every operation, got %d requests and %d credential reads", requests.Load(), credentials.Load())
	}
}

func TestProfileIdentityChecksLiveExactPair(t *testing.T) {
	responses := profileIdentityResponses()
	responses[2].body = strings.Replace(responses[2].body, `"16"`, `"17"`, 1)
	reader, requests, credentials := profileIdentityFixture(t, responses)
	if err := reader.Check(t.Context(), profileIdentityQuery()); err != nil || requests.Load() != 3 || credentials.Load() != 1 {
		t.Fatalf("profile identity error = %v, requests = %d, credential reads = %d", err, requests.Load(), credentials.Load())
	}
}

func TestProfileIdentityChecksExactParentBeforeChildExists(t *testing.T) {
	for _, test := range []struct {
		name string
		uid  UID
		body string
		want error
	}{
		{name: "live parent", uid: "namespace-a", body: profileNamespace},
		{name: "different lifetime", uid: "namespace-b", body: profileNamespace, want: ErrProfileIdentityMismatch},
		{name: "terminating", uid: "namespace-a", body: strings.Replace(profileNamespace, "Active", "Terminating", 1), want: ErrProfileIdentityMismatch},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, requests, _ := profileIdentityFixture(t, []provenanceResponse{{path: provenanceNamespacePath, body: test.body}})
			err := reader.CheckNamespace(t.Context(), "cluster-a", "account-a", test.uid)
			if !errors.Is(err, test.want) || requests.Load() != 1 {
				t.Fatalf("namespace check error = %v, want %v, requests = %d", err, test.want, requests.Load())
			}
		})
	}
}

func TestProfileIdentitySeparatesMismatchFromUnavailability(t *testing.T) {
	for _, test := range []struct {
		name   string
		index  int
		body   string
		status int
		want   error
	}{
		{name: "missing namespace", index: 0, body: profileNS404, status: http.StatusNotFound, want: ErrProfileIdentityMismatch},
		{name: "missing ServiceAccount", index: 1, body: profileSA404, status: http.StatusNotFound, want: ErrProfileIdentityMismatch},
		{name: "namespace removed during account read", index: 2, body: profileNS404, status: http.StatusNotFound, want: ErrProfileIdentityMismatch},
		{name: "recreated namespace during account read", index: 2, body: strings.Replace(profileNamespace, "namespace-a", "namespace-b", 1), want: ErrProfileIdentityMismatch},
		{name: "recreated ServiceAccount", index: 1, body: strings.Replace(provenanceAccount, "sa-a", "sa-b", 1), want: ErrProfileIdentityMismatch},
		{name: "deleting namespace", index: 0, body: strings.Replace(profileNamespace, `"resourceVersion":`, `"deletionTimestamp":"2026-12-05T10:30:00Z","resourceVersion":`, 1), want: ErrProfileIdentityMismatch},
		{name: "terminating namespace", index: 2, body: strings.Replace(profileNamespace, `"Active"`, `"Terminating"`, 1), want: ErrProfileIdentityMismatch},
		{name: "deleting ServiceAccount", index: 1, body: strings.Replace(provenanceAccount, `"resourceVersion":`, `"deletionTimestamp":"2026-12-05T10:30:00Z","resourceVersion":`, 1), want: ErrProfileIdentityMismatch},
		{name: "denied read", index: 1, status: http.StatusForbidden, want: ErrUnavailable},
		{name: "HTTP unavailable", index: 0, status: http.StatusServiceUnavailable, want: ErrUnavailable},
		{name: "bare 404", index: 0, status: http.StatusNotFound, want: ErrInvalidResponse},
		{name: "wrong object named by 404", index: 1, body: strings.Replace(profileSA404, "app-a", "app-b", 1), status: http.StatusNotFound, want: ErrInvalidResponse},
		{name: "wrong kind named by 404", index: 1, body: profileNS404, status: http.StatusNotFound, want: ErrInvalidResponse},
		{name: "duplicate 404 details", index: 1, body: strings.Replace(profileSA404, `"name":`, `"name":"app-b","name":`, 1), status: http.StatusNotFound, want: ErrInvalidResponse},
		{name: "not found envelope with success status", index: 1, body: profileSA404, want: ErrInvalidResponse},
		{name: "missing namespace phase", index: 0, body: provenanceNamespace, want: ErrInvalidResponse},
		{name: "invalid namespace phase", index: 0, body: strings.Replace(profileNamespace, `"Active"`, `"Different"`, 1), want: ErrInvalidResponse},
		{name: "wrong namespace returned", index: 0, body: strings.Replace(profileNamespace, "account-a", "account-b", 1), want: ErrInvalidResponse},
		{name: "wrong ServiceAccount namespace returned", index: 1, body: strings.Replace(provenanceAccount, "account-a", "account-b", 1), want: ErrInvalidResponse},
		{name: "wrong ServiceAccount returned", index: 1, body: strings.Replace(provenanceAccount, "app-a", "app-b", 1), want: ErrInvalidResponse},
		{name: "missing ServiceAccount UID", index: 1, body: strings.Replace(provenanceAccount, `"uid":"sa-a",`, "", 1), want: ErrInvalidResponse},
		{name: "malformed deletion timestamp", index: 1, body: strings.Replace(provenanceAccount, `"resourceVersion":`, `"deletionTimestamp":"invalid","resourceVersion":`, 1), want: ErrInvalidResponse},
		{name: "malformed closing bracket", index: 2, body: `{"kind":"Namespace"`, want: ErrInvalidResponse},
	} {
		t.Run(test.name, func(t *testing.T) {
			responses := profileIdentityResponses()
			responses[test.index].body = test.body
			responses[test.index].status = test.status
			reader, requests, _ := profileIdentityFixture(t, responses)
			err := reader.Check(t.Context(), profileIdentityQuery())
			if !errors.Is(err, test.want) || errors.Is(err, ErrProfileIdentityMismatch) == errors.Is(err, ErrUnavailable) ||
				int(requests.Load()) != test.index+1 {
				t.Fatalf("profile identity error = %v, want %v, requests = %d", err, test.want, requests.Load())
			}
		})
	}
}

func TestProfileIdentityRejectsInvalidScopeBeforeCredentialRead(t *testing.T) {
	reader, requests, credentials := profileIdentityFixture(t, nil)
	for _, edit := range []func(*ProfileIdentityQuery){
		func(q *ProfileIdentityQuery) { q.ClusterID = "different-cluster" },
		func(q *ProfileIdentityQuery) { q.AccountID = "account-a/other" },
		func(q *ProfileIdentityQuery) { q.ApplicationID = "%2e%2e" },
		func(q *ProfileIdentityQuery) { q.NamespaceUID = "" },
		func(q *ProfileIdentityQuery) { q.ServiceAccountUID = "" },
	} {
		query := profileIdentityQuery()
		edit(&query)
		if err := reader.Check(t.Context(), query); !errors.Is(err, ErrInvalidProfileIdentityQuery) {
			t.Fatalf("profile identity error = %v", err)
		}
	}
	if requests.Load() != 0 || credentials.Load() != 0 {
		t.Fatalf("unexpected requests = %d, credential reads = %d", requests.Load(), credentials.Load())
	}
}

func profileIdentityQuery() ProfileIdentityQuery {
	return ProfileIdentityQuery{
		ClusterID: "cluster-a", AccountID: "account-a", ApplicationID: "app-a",
		NamespaceUID: "namespace-a", ServiceAccountUID: "sa-a",
	}
}

func profileIdentityResponses() []provenanceResponse {
	return []provenanceResponse{
		{path: provenanceNamespacePath, body: profileNamespace},
		{path: provenanceAccountPath, body: provenanceAccount},
		{path: provenanceNamespacePath, body: profileNamespace},
	}
}

func profileIdentityFixture(t *testing.T, responses []provenanceResponse) (*ProfileIdentityReader, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	return profileReadFixture(t, func(index int, path string) (provenanceResponse, bool) {
		if index >= len(responses) || path != responses[index].path {
			return provenanceResponse{}, false
		}
		return responses[index], true
	})
}

func profileReadFixture(t *testing.T, next func(int, string) (provenanceResponse, bool)) (*ProfileIdentityReader, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	var requests, credentials atomic.Int32
	_, config := testReader(t, func(w http.ResponseWriter, r *http.Request) {
		index := int(requests.Add(1)) - 1
		response, expected := next(index, r.URL.Path)
		if !expected || r.URL.RawQuery != "" ||
			r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer profile-reader" ||
			r.Header.Get("Cache-Control") != "no-cache, no-store" {
			t.Errorf("unexpected Kubernetes request %d: %s %s", index, r.Method, r.URL.RequestURI())
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if response.status != 0 {
			w.WriteHeader(response.status)
		}
		fmt.Fprint(w, response.body)
	}, nil)
	reader, err := NewProfileIdentityReader(ProfileIdentityConfig{
		ClusterID: "cluster-a", Origin: config.Origin, RootCAs: config.RootCAs, Timeout: config.Timeout,
		Credentials: func(context.Context) (string, error) {
			credentials.Add(1)
			return "profile-reader", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return reader, &requests, &credentials
}
