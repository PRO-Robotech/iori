// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	jobNamespacePath    = "/api/v1/namespaces/account-a"
	jobPath             = "/apis/batch/v1/namespaces/account-a/jobs/migrate-54"
	jobMarkerAnnotation = "owner.example/command"
	jobNamespace        = `{"kind":"Namespace","apiVersion":"v1","metadata":{"name":"account-a","uid":"namespace-a","resourceVersion":"17"}}`
	nativeJob           = `{
	  "kind":"Job","apiVersion":"batch/v1",
	  "metadata":{"name":"migrate-54","namespace":"account-a","uid":"job-a","resourceVersion":"32",
	    "annotations":{"owner.example/command":"command-54","example.com/private":"private-value"},
	    "labels":{"iori.example/component":"worker"},"deletionTimestamp":null},
	  "spec":{"suspend":false,"template":{"spec":{"containers":[{"image":"private.example/worker"}]}}},
	  "status":{"active":0,"succeeded":1,"failed":2,"startTime":"2026-12-05T10:30:00Z",
	    "completionTime":"2026-12-05T10:31:00Z","conditions":[
	      {"type":"Complete","status":"True","lastTransitionTime":"2026-12-05T10:31:00Z","message":"private-value"},
	      {"type":"Suspended","status":"False","lastTransitionTime":null}]}
	}`
)

func TestGetJobReadsExactNativeObservation(t *testing.T) {
	var credentials atomic.Int32
	var mu sync.Mutex
	var requests []string
	reader := newTestJobReader(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer test-reader" ||
			r.Header.Get("Cache-Control") != "no-cache, no-store" {
			t.Error("expected an authenticated Most Recent GET")
		}
		mu.Lock()
		requests = append(requests, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case jobNamespacePath:
			writeJSON(w, jobNamespace)
		case jobPath:
			writeJSON(w, nativeJob)
		default:
			t.Errorf("unexpected endpoint: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}, func(cfg *JobConfig) {
		cfg.Credentials = func(context.Context) (string, error) {
			credentials.Add(1)
			return "test-reader", nil
		}
	})
	got, err := reader.Get(t.Context(), jobQuery())
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{jobNamespacePath, jobPath, jobNamespacePath}; !reflect.DeepEqual(requests, want) || credentials.Load() != 1 {
		t.Fatalf("requests = %v, credential calls = %d", requests, credentials.Load())
	}
	start := time.Date(2026, 12, 5, 10, 30, 0, 0, time.UTC)
	end := start.Add(time.Minute)
	suspended := false
	want := JobObservation{
		Name: "migrate-54", Namespace: "account-a", NamespaceUID: "namespace-a", UID: "job-a", ResourceVersion: "32", Suspend: &suspended,
		Succeeded: 1, Failed: 2, StartTime: &start, CompletionTime: &end,
		Conditions: []JobCondition{{Type: "Complete", Status: "True", LastTransitionTime: &end}, {Type: "Suspended", Status: "False"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("observation = %#v, want %#v", got, want)
	}
}

func TestGetJobRejectsUnboundOrMalformedObservation(t *testing.T) {
	for _, pair := range []struct {
		name            string
		namespaceBefore string
		namespaceAfter  string
		job             string
		status          int
		want            error
		calls           int32
	}{
		{name: "exact Job and Namespace", calls: 3},
		{name: "wrong namespace UID before read", namespaceBefore: strings.Replace(jobNamespace, "namespace-a", "namespace-b", 1), want: ErrJobIdentityMismatch, calls: 1},
		{name: "namespace recreated after read", namespaceAfter: strings.Replace(jobNamespace, "namespace-a", "namespace-b", 1), want: ErrJobIdentityMismatch, calls: 3},
		{name: "same Job name with replacement UID", job: strings.Replace(nativeJob, "job-a", "job-b", 1), want: ErrJobIdentityMismatch, calls: 2},
		{name: "wrong Job namespace", job: strings.Replace(nativeJob, "account-a", "account-b", 1), want: ErrJobIdentityMismatch, calls: 2},
		{name: "wrong Job name", job: strings.Replace(nativeJob, "migrate-54", "migrate-55", 1), want: ErrJobIdentityMismatch, calls: 2},
		{name: "wrong command", job: strings.Replace(nativeJob, "command-54", "command-55", 1), want: ErrJobIdentityMismatch, calls: 2},
		{name: "missing selected marker", job: strings.Replace(nativeJob, jobMarkerAnnotation, "owner.example/other-command", 1), want: ErrJobIdentityMismatch, calls: 2},
		{name: "wrong Environment label", job: strings.Replace(nativeJob, `"worker"`, `"other"`, 1), want: ErrJobIdentityMismatch, calls: 2},
		{name: "duplicate command annotation", job: strings.Replace(nativeJob, `"owner.example/command":"command-54"`, `"owner.example/command":"stale","owner.example/command":"command-54"`, 1), want: ErrInvalidResponse, calls: 2},
		{name: "missing native UID", job: strings.Replace(nativeJob, `"uid":"job-a",`, "", 1), want: ErrInvalidResponse, calls: 2},
		{name: "wrong API kind", job: strings.Replace(nativeJob, `"Job"`, `"CronJob"`, 1), want: ErrInvalidResponse, calls: 2},
		{name: "malformed lifecycle condition", job: strings.Replace(nativeJob, `"status":"True"`, `"status":"Done"`, 1), want: ErrInvalidResponse, calls: 2},
		{name: "negative count", job: strings.Replace(nativeJob, `"failed":2`, `"failed":-1`, 1), want: ErrInvalidResponse, calls: 2},
		{name: "disappeared Job", status: http.StatusNotFound, want: ErrUnavailable, calls: 2},
		{name: "denied Job", status: http.StatusForbidden, want: ErrUnavailable, calls: 2},
	} {
		t.Run(pair.name, func(t *testing.T) {
			var count atomic.Int32
			reader := newTestJobReader(t, func(w http.ResponseWriter, r *http.Request) {
				n := count.Add(1)
				switch r.URL.Path {
				case jobNamespacePath:
					body := jobNamespace
					if n == 1 && pair.namespaceBefore != "" {
						body = pair.namespaceBefore
					}
					if n == 3 && pair.namespaceAfter != "" {
						body = pair.namespaceAfter
					}
					writeJSON(w, body)
				case jobPath:
					if pair.status != 0 {
						w.WriteHeader(pair.status)
						return
					}
					body := pair.job
					if body == "" {
						body = nativeJob
					}
					writeJSON(w, body)
				default:
					t.Errorf("unexpected endpoint: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}, nil)
			got, err := reader.Get(t.Context(), jobQuery())
			if !errors.Is(err, pair.want) || (pair.want != nil && !reflect.DeepEqual(got, JobObservation{})) || count.Load() != pair.calls {
				t.Fatalf("observation = %#v, error = %v, requests = %d", got, err, count.Load())
			}
		})
	}
}

func TestGetJobRequiresExpectedIdentityBeforeNetwork(t *testing.T) {
	reader := newTestJobReader(t, func(http.ResponseWriter, *http.Request) {
		t.Error("unbound query reached the API server")
	}, nil)
	for _, query := range []JobQuery{
		{Name: "migrate-54", CommandMarker: "command-54"},
		{Name: "migrate-54", UID: "job-a"},
		{Name: "../migrate-54", UID: "job-a", CommandMarker: "command-54"},
	} {
		if got, err := reader.Get(t.Context(), query); !errors.Is(err, ErrInvalidJobQuery) || !reflect.DeepEqual(got, JobObservation{}) {
			t.Fatalf("observation = %#v, error = %v", got, err)
		}
	}
}

func jobQuery() JobQuery {
	return JobQuery{Name: "migrate-54", UID: "job-a", CommandMarker: "command-54"}
}

func newTestJobReader(t *testing.T, handler http.HandlerFunc, setup func(*JobConfig)) *JobReader {
	t.Helper()
	_, config := testReader(t, handler, nil)
	cfg := JobConfig{Config: config, NamespaceUID: "namespace-a", CommandMarkerAnnotation: jobMarkerAnnotation}
	if setup != nil {
		setup(&cfg)
	}
	reader, err := NewJobReader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return reader
}
