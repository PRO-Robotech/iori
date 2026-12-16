// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestFoundationKVActivation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		codes   []int
		readyAt int
		accept  bool
		methods []string
	}{
		{"upgrade then enabled", []int{400, 200, 204, 200}, 4, true, []string{"GET", "GET", "POST", "GET"}},
		{"already enabled", []int{200}, 1, true, []string{"GET"}},
		{"missing right", []int{403}, 0, false, []string{"GET"}},
		{"wrong mount", []int{404}, 0, false, []string{"GET"}},
		{"unconfirmed write", []int{200, 204, 200}, 0, false, []string{"GET", "POST", "GET"}},
		{"lost acknowledgement", []int{200, 500, 200}, 3, true, []string{"GET", "POST", "GET"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			methods := make(chan string, 10)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/platform-secrets/config" || r.Header.Get("X-Vault-Token") != "synthetic" {
					w.WriteHeader(403)
					return
				}
				methods <- r.Method
				i := len(methods)
				if i > len(tc.codes) {
					w.WriteHeader(500)
					return
				}
				w.WriteHeader(tc.codes[i-1])
				if tc.codes[i-1] == 200 {
					if tc.readyAt == i {
						io.WriteString(w, `{"data":{"cas_required":true}}`)
					} else {
						io.WriteString(w, `{"data":{"cas_required":false}}`)
					}
				}
			}))
			defer server.Close()
			bao := baoClient{server.URL, server.Client()}
			err := bao.requirePlatformCAS(t.Context(), "synthetic", []byte(`{"cas_required":true}`))
			if tc.accept != (err == nil) {
				t.Fatalf("unexpected activation result: %v", err)
			}
			close(methods)
			var got []string
			for m := range methods {
				got = append(got, m)
			}
			if !slices.Equal(got, tc.methods) {
				t.Fatalf("requests %v", got)
			}
		})
	}
}
