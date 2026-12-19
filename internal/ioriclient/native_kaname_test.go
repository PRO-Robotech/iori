// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
)

func TestNativeKanameWorkloadPostReportsInterruptedResponseWithoutReplay(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		failure ResponseFailure
	}{
		{"lost headers", 0, ResponseTransportFailure},
		{"interrupted body", http.StatusOK, ResponseBodyFailure},
		{"complete malformed body", http.StatusOK, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			account := federationTestJSON(t, federationServiceAccount())
			var posts atomic.Int32
			config := federationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == federationPath:
					_, _ = w.Write(account)
				case r.Method == http.MethodPost && r.URL.Path == federationPath+"/keys":
					posts.Add(1)
					if tc.status == 0 {
						panic(http.ErrAbortHandler)
					}
					if tc.failure == ResponseBodyFailure {
						w.Header().Set("Content-Length", "128")
					}
					_, _ = io.WriteString(w, `{"partial":`)
				default:
					t.Error("unexpected workload registration request")
					w.WriteHeader(http.StatusBadRequest)
				}
			})
			client := federationTestClient(t, config)
			ticket, meta, err := client.SubmitWorkloadFederation(t.Context(), federationTestInput(t), nativeUser, nil)
			if !errors.Is(err, ErrAmbiguous) || ExitCode(err) != 10 || ticket != (WorkloadFederationTicket{}) {
				t.Fatalf("unexpected workload mutation outcome: %v", err)
			}
			want := ResponseMeta{HTTPStatus: tc.status, Failure: tc.failure}
			if tc.status == http.StatusOK {
				want.RequestID = testRequest
			}
			if meta.HTTPStatus != want.HTTPStatus || meta.Failure != want.Failure || meta.RequestID != want.RequestID {
				t.Fatalf("response metadata = %+v, want %+v", meta, want)
			}
			if posts.Load() != 1 {
				t.Fatalf("sent %d workload mutation POSTs, want 1", posts.Load())
			}
		})
	}
}
