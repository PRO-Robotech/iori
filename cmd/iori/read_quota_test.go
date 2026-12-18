// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSingleStatusHonorsQuotaForOneRevisionAndActor(t *testing.T) {
	const env = "ien-0123456789abcdefg"
	const failure = `{"code":8,"message":"request rate limit exceeded","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"RATE_LIMITED","metadata":{"nextAction":"retry_same_request","retryable":"true"}}]}`
	for _, tc := range []struct {
		name, after  string
		changeActor  bool
		wantRequests int32
	}{
		{"same revision after quota", "1", false, 2},
		{"actor changed before retry", "1", true, 1},
		{"missing delay", "", false, 1},
		{"beyond request budget", "300", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := protectedFixtureDir(t)
			var calls atomic.Int32
			replacement := make(chan string, 1)
			start := time.Now()
			key := configureReadCommandFixture(t, dir, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RequestURI() != "/iori/v1/environments/"+env+"/status?revision=4" {
					t.Error("status changed its method, environment or revision")
				}
				if calls.Add(1) == 1 {
					if tc.changeActor {
						if err := os.WriteFile(filepath.Join(dir, "token"), []byte(<-replacement), 0600); err != nil {
							t.Error(err)
						}
					}
					if tc.after != "" {
						w.Header().Set("Retry-After", tc.after)
					}
					w.WriteHeader(http.StatusTooManyRequests)
					fmt.Fprint(w, failure)
					return
				}
				if time.Since(start) < time.Second {
					t.Error("retried before Retry-After")
				}
				fmt.Fprintf(w, `{"address":%s,"revision":"4","desiredRevision":"4","evaluatedAt":"2026-12-18T12:00:00Z","state":"handoff","result":"wait","nextAction":"wait","pendingRouteRetirements":0,"diagnostics":[]}`, promotionTestAddress(env))
			}))
			if tc.changeActor {
				replacement <- signedFixtureForUser(t, key, "other-user")
			}
			var output, diagnostics bytes.Buffer
			code := run(t.Context(), []string{"status", "--env", env, "--revision", "4"}, &output, &diagnostics)
			if calls.Load() != tc.wantRequests {
				t.Fatalf("got %d requests, want %d", calls.Load(), tc.wantRequests)
			}
			if tc.wantRequests == 2 {
				if code != 0 || diagnostics.Len() != 0 || !strings.Contains(output.String(), `"revision":"4"`) || !strings.Contains(output.String(), `"state":"handoff"`) {
					t.Fatalf("status failed with code %d: %s", code, &diagnostics)
				}
			} else if code == 0 || output.Len() != 0 || diagnostics.Len() == 0 {
				t.Fatalf("invalid retry was accepted, exit %d", code)
			}
		})
	}
}
