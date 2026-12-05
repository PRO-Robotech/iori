// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testPodBookmark(rv string) string {
	return fmt.Sprintf(`{"type":"BOOKMARK","object":{"kind":"Pod","apiVersion":"v1",`+
		`"metadata":{"resourceVersion":%q,"creationTimestamp":null},"spec":{"containers":null},"status":{}}}`+"\n", rv)
}

func TestProvePodCollectionUnchangedUsesTheExactListScope(t *testing.T) {
	var calls atomic.Int32
	reader, _ := testReader(t, func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		query := req.URL.Query()
		ttl, err := strconv.Atoi(query.Get("timeoutSeconds"))
		if req.Method != http.MethodGet || req.URL.Path != "/api/v1/namespaces/account-a/pods" || len(query) != 5 ||
			query.Get("labelSelector") != selectKey+"="+selectValue || query.Get("resourceVersion") != "9" ||
			query.Get("watch") != "true" || query.Get("allowWatchBookmarks") != "true" || err != nil || ttl != 4 ||
			req.Header.Get("Accept") != "application/json" || req.Header.Get("Authorization") != "Bearer test-reader" ||
			req.Header.Get("Cache-Control") != "no-cache, no-store" {
			t.Error("watch escaped the installed scope or requested invalid watch semantics")
		}
		writeJSON(w, testPodBookmark("9")+testPodBookmark("10")+testPodBookmark("10")+testPodBookmark("101"))
	}, nil)
	if err := reader.ProvePodCollectionUnchanged(t.Context(), "9", "100"); err != nil || calls.Load() != 1 {
		t.Fatalf("scoped watch requests = %d, proof = %v", calls.Load(), err)
	}
}

func TestProvePodCollectionUnchangedRejectsUncertainContinuity(t *testing.T) {
	covering := testPodBookmark("200")
	for _, test := range []struct {
		name, body string
		status     int
		want       error
	}{
		{name: "empty stream", want: ErrUnavailable},
		{name: "early bookmark then EOF", body: testPodBookmark("199"), want: ErrUnavailable},
		{name: "truncated envelope", body: strings.TrimSuffix(covering, "\n"), want: ErrUnavailable},
		{name: "http gone", status: http.StatusGone, body: covering, want: ErrUnavailable},
		{name: "watch gone", body: `{"type":"ERROR","object":{"kind":"Status","apiVersion":"v1","code":410}}` + "\n" + covering, want: ErrUnavailable},
		{name: "regressed below first", body: testPodBookmark("99") + covering, want: ErrInvalidResponse},
		{name: "regressed after early bookmark", body: testPodBookmark("190") + testPodBookmark("150") + covering, want: ErrInvalidResponse},
		{name: "not a bookmark event", body: strings.Replace(covering, `"BOOKMARK"`, `"UNKNOWN"`, 1), want: ErrInvalidResponse},
		{name: "wrong resource", body: strings.Replace(covering, `"Pod"`, `"Lease"`, 1), want: ErrInvalidResponse},
		{name: "wrong API version", body: strings.Replace(covering, `"v1"`, `"v2"`, 1), want: ErrInvalidResponse},
		{name: "wrong Pod identity shape", body: strings.Replace(covering, `"creationTimestamp":null`, `"name":"worker"`, 1), want: ErrInvalidResponse},
		{name: "Pod data in a bookmark", body: strings.Replace(covering, `"status":{}`, `"status":{"phase":"Running"}`, 1), want: ErrInvalidResponse},
		{name: "duplicate type", body: strings.Replace(covering, `"type":`, `"type":"MODIFIED","type":`, 1), want: ErrInvalidResponse},
		{name: "opaque watch revision", body: testPodBookmark("opaque-pod-revision"), want: ErrInvalidResponse},
		{name: "event count limit", body: strings.Repeat(testPodBookmark("199"), maxPodWatchEvents) + covering, want: ErrLimit},
		{name: "line size limit", body: strings.Repeat(" ", maxPodWatchLineBytes) + covering, want: ErrLimit},
		{name: "total size limit", body: strings.Repeat(strings.Repeat(" ", maxPodWatchLineBytes-1024)+testPodBookmark("199"), 5) + covering, want: ErrLimit},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, _ := testReader(t, func(w http.ResponseWriter, _ *http.Request) {
				if test.status != 0 {
					w.WriteHeader(test.status)
				}
				writeJSON(w, test.body)
			}, nil)
			if err := reader.ProvePodCollectionUnchanged(t.Context(), "100", "200"); !errors.Is(err, test.want) {
				t.Fatalf("want %v, got %v", test.want, err)
			}
		})
	}
	for _, event := range []string{"ADDED", "MODIFIED", "DELETED"} {
		t.Run(event, func(t *testing.T) {
			reader, _ := testReader(t, func(w http.ResponseWriter, _ *http.Request) {
				changed := strings.Replace(testPodBookmark("201"), `"BOOKMARK"`, strconv.Quote(event), 1)
				writeJSON(w, testPodBookmark("199")+changed+covering)
			}, nil)
			if err := reader.ProvePodCollectionUnchanged(t.Context(), "100", "200"); !errors.Is(err, ErrPodCollectionChanged) {
				t.Fatalf("scoped object event failed to invalidate proof: %v", err)
			}
		})
	}
}

func TestProvePodCollectionUnchangedValidatesRevisionsAndContextBeforeWatch(t *testing.T) {
	var calls atomic.Int32
	reader, _ := testReader(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}, nil)
	const maximum = "18446744073709551615"
	if err := reader.ProvePodCollectionUnchanged(t.Context(), maximum, maximum); err != nil {
		t.Fatalf("identical revisions should skip the watch: %v", err)
	}
	for _, rv := range []ResourceVersion{"", "0", "09", "+9", "9 ", " 9", "9_0", "-9", "18446744073709551616", "opaque"} {
		if err := reader.ProvePodCollectionUnchanged(t.Context(), rv, "100"); !errors.Is(err, ErrInvalidResponse) {
			t.Fatalf("invalid start revision accepted: %v", err)
		}
		if err := reader.ProvePodCollectionUnchanged(t.Context(), "9", rv); !errors.Is(err, ErrInvalidResponse) {
			t.Fatalf("invalid end revision accepted: %v", err)
		}
	}
	if err := reader.ProvePodCollectionUnchanged(t.Context(), "100", "9"); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("reversed revisions accepted: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := reader.ProvePodCollectionUnchanged(ctx, "100", "200"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled proof error = %v", err)
	}
	ctx, cancel = context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := reader.ProvePodCollectionUnchanged(ctx, "100", "200"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("proof without time for a server watch = %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("invalid or equal inputs made %d requests", calls.Load())
	}
}
