// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const terminalContinuityPod = `{"metadata":{"name":"old-worker","namespace":"account-a","uid":"old-pod-uid",` +
	`"resourceVersion":"88","labels":{"iori.example/component":"worker"}},"spec":{},"status":{"phase":"Succeeded"}}`

func TestProvePodCollectionUnchangedReadsEverySmallRevisionExactly(t *testing.T) {
	const continueToken = "page+two/="
	var calls atomic.Int32
	reader, _ := testReader(t, func(w http.ResponseWriter, req *http.Request) {
		call := calls.Add(1)
		query := req.URL.Query()
		if req.Method != http.MethodGet || req.URL.Path != "/api/v1/namespaces/account-a/pods" ||
			query.Get("labelSelector") != selectKey+"="+selectValue || query.Get("limit") != "64" || query.Has("watch") ||
			req.Header.Get("Authorization") != "Bearer test-reader" {
			t.Error("Exact LIST escaped the installed request scope")
		}
		if call == 2 {
			if len(query) != 3 || query.Get("continue") != continueToken || query.Has("resourceVersion") || query.Has("resourceVersionMatch") {
				t.Error("continuation did not carry the Exact LIST revision")
			}
			writeJSON(w, listBody("100", "", terminalContinuityPod))
			return
		}
		if call > 5 {
			t.Error("unexpected extra Exact LIST")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		want := []string{"100", "", "101", "102", "103"}[call-1]
		if len(query) != 4 || query.Get("resourceVersionMatch") != "Exact" || query.Get("resourceVersion") != want || query.Has("continue") {
			t.Errorf("initial page did not request Exact revision %s", want)
		}
		if call == 1 {
			writeJSON(w, listBody(want, continueToken, fixturePod))
			return
		}
		writeJSON(w, listBody(want, "", terminalContinuityPod, fixturePod))
	}, nil)
	if err := reader.ProvePodCollectionUnchanged(t.Context(), "100", "103"); err != nil || calls.Load() != 5 {
		t.Fatalf("small revision gap sent %d requests, proof = %v", calls.Load(), err)
	}
}

func TestProvePodCollectionUnchangedRejectsInconsistentExactLists(t *testing.T) {
	for _, test := range []struct {
		name string
		// The transient cases would return the baseline again at revision 102.
		at101  string
		status int
		want   error
	}{
		{name: "transient selected Pod", at101: listBody("101", "", fixturePod, terminalContinuityPod), want: ErrPodCollectionChanged},
		{name: "selected Pod disappears", at101: listBody("101", ""), want: ErrPodCollectionChanged},
		{name: "selected object changes", at101: listBody("101", "", strings.Replace(fixturePod, `"pod-004"`, `"pod-005"`, 1)), want: ErrPodCollectionChanged},
		{name: "API returns a different exact revision", at101: listBody("102", "", fixturePod), want: ErrInvalidResponse},
		{name: "expired exact revision", status: http.StatusGone, want: ErrExpired},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, _ := testReader(t, func(w http.ResponseWriter, req *http.Request) {
				rv := req.URL.Query().Get("resourceVersion")
				if rv == "101" {
					if test.status != 0 {
						w.WriteHeader(test.status)
						return
					}
					writeJSON(w, test.at101)
					return
				}
				writeJSON(w, listBody(rv, "", fixturePod))
			}, nil)
			if err := reader.ProvePodCollectionUnchanged(t.Context(), "100", "102"); !errors.Is(err, test.want) {
				t.Fatalf("want %v, got %v", test.want, err)
			}
		})
	}
	t.Run("continuation returns a different revision", func(t *testing.T) {
		reader, _ := testReader(t, func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Query().Has("continue") {
				writeJSON(w, listBody("101", "", terminalContinuityPod))
				return
			}
			writeJSON(w, listBody("100", "token", fixturePod))
		}, nil)
		if err := reader.ProvePodCollectionUnchanged(t.Context(), "100", "102"); !errors.Is(err, ErrInvalidResponse) {
			t.Fatalf("mixed-revision pagination returned %v", err)
		}
	})
}

func TestProvePodCollectionUnchangedUsesTheInstalledNamespaceMetadataWatch(t *testing.T) {
	const laterUnrelatedPod = `{"type":"MODIFIED","object":{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1",` +
		`"metadata":{"resourceVersion":"101","namespace":"account-a","name":"other","uid":"uid-other","labels":{"iori.example/component":"other"}}}}` + "\n"
	var calls atomic.Int32
	reader, _ := testReader(t, func(w http.ResponseWriter, req *http.Request) {
		call := calls.Add(1)
		query := req.URL.Query()
		if req.Method != http.MethodGet || req.URL.Path != "/api/v1/namespaces/account-a/pods" || query.Get("resourceVersion") != "9" ||
			req.Header.Get("Authorization") != "Bearer test-reader" || req.Header.Get("Cache-Control") != "no-cache, no-store" {
			t.Error("continuity requests escaped the exact installed scope")
		}
		switch call {
		case 1:
			if len(query) != 4 || query.Get("resourceVersionMatch") != "Exact" || query.Get("labelSelector") != selectKey+"="+selectValue ||
				query.Get("limit") != "64" || req.Header.Get("Accept") != "application/json" {
				t.Error("initial LIST did not obtain the exact selected collection")
			}
			writeJSON(w, listBody("9", "", fixturePod, terminalContinuityPod))
		case 2:
			if len(query) != 4 || query.Get("watch") != "true" || query.Get("allowWatchBookmarks") != "true" ||
				query.Get("timeoutSeconds") != "4" || req.Header.Get("Accept") != podMetadataWatchAccept {
				t.Error("WATCH did not request only the namespaced metadata stream")
			}
			w.Header().Set("Content-Type", "application/json;stream=watch")
			_, _ = w.Write([]byte(laterUnrelatedPod))
		default:
			t.Error("unexpected continuity request")
			w.WriteHeader(http.StatusBadRequest)
		}
	}, nil)
	if err := reader.ProvePodCollectionUnchanged(t.Context(), "9", "100"); err != nil || calls.Load() != 2 {
		t.Fatalf("scoped proof sent %d requests, result = %v", calls.Load(), err)
	}
}

func TestProvePodCollectionUnchangedRejectsMissingNativeHistory(t *testing.T) {
	for _, tc := range []struct {
		name       string
		baseline   string
		watchCode  int
		wantErr    error
		watchCalls int32
	}{
		{"baseline revision mismatch", "101", 0, ErrInvalidResponse, 0},
		{"watch history expired", "100", http.StatusGone, ErrUnavailable, 1},
		{"metadata projection unavailable", "100", http.StatusNotAcceptable, ErrUnavailable, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			reader, _ := testReader(t, func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Query().Get("watch") != "true" {
					writeJSON(w, listBody(tc.baseline, "", terminalContinuityPod))
					return
				}
				calls.Add(1)
				w.WriteHeader(tc.watchCode)
			}, nil)
			err := reader.ProvePodCollectionUnchanged(t.Context(), "100", "200")
			if !errors.Is(err, tc.wantErr) || calls.Load() != tc.watchCalls {
				t.Fatalf("watch attempts = %d, proof = %v", calls.Load(), err)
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
	ctx, cancel = context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := reader.ProvePodCollectionUnchanged(ctx, "100", "200"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("proof without time for a server watch = %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("invalid or equal inputs made %d requests", calls.Load())
	}
}
