// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthorizationAgentUnixStartup(t *testing.T) {
	for _, tc := range []struct {
		name         string
		statuses     []int
		startupReads int
	}{
		{"wait for readiness", []int{http.StatusForbidden, http.StatusInternalServerError, http.StatusOK}, 3},
		{"fail after first success", []int{http.StatusOK, http.StatusInternalServerError}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads atomic.Int32
			socket := serveBaoAuditTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/v1/"+platformHumanConfigPath ||
					r.Header.Get("X-Vault-Request") != "true" {
					t.Error("unexpected Agent request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				index := int(reads.Add(1)) - 1
				if index >= len(tc.statuses) {
					t.Error("unexpected extra Agent read")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				status := tc.statuses[index]
				w.WriteHeader(status)
				if status == http.StatusOK {
					_, _ = io.WriteString(w, `{"data":{"ready":true}}`)
				}
			})
			client := newAuditAgentClient(socket)
			t.Cleanup(client.CloseIdleConnections)
			read := authorizationAgentReader(func(ctx context.Context, path string) (map[string]any, error) {
				return readBaoAudit(ctx, client, path)
			})
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()

			data, err := read(ctx, platformHumanConfigPath)
			if err != nil || data["ready"] != true || int(reads.Load()) != tc.startupReads {
				t.Fatalf("Agent startup used %d reads, want %d, error %v", reads.Load(), tc.startupReads, err)
			}
			if tc.startupReads == len(tc.statuses) {
				return
			}

			data, err = read(ctx, platformHumanConfigPath)
			if data != nil || !errors.Is(err, errBaoAuditUnavailable) || !strings.Contains(err.Error(), "HTTP 500") ||
				ctx.Err() != nil || int(reads.Load()) != len(tc.statuses) {
				t.Fatalf("follow-up Agent read used %d total reads, want %d and HTTP 500, error %v",
					reads.Load(), len(tc.statuses), err)
			}
		})
	}
}
