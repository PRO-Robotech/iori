// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestDatabaseOrderStatusValidatesFreshScopedResponse(t *testing.T) {
	source := "db-" + strings.Repeat("a", 64)
	valid := `{"environmentId":"` + testEnv + `","requestId":"primary","sourceId":"` + source +
		`","class":"postgres-small","revision":"5","phase":"Ready","reason":"PostgreSQLReady","nextAction":"VerifyApplicationAccess",` +
		`"evaluatedAt":"2026-12-20T04:01:00Z","observedAt":"2026-12-20T04:00:59Z","freshUntil":"2026-12-20T04:01:05Z"}`
	for _, tc := range []struct{ name, body string }{
		{"valid", valid},
		{"cross-environment", strings.Replace(valid, testEnv, "ien-0123456789abcdefh", 1)},
		{"wrong request", strings.Replace(valid, "primary", "other", 1)},
		{"without SQL reason", strings.Replace(valid, "PostgreSQLReady", "WaitingForBinding", 1)},
		{"observation expired", strings.Replace(valid, "04:01:05Z", "04:01:00Z", 1)},
		{"observation too long", strings.Replace(valid, "04:01:05Z", "04:02:00Z", 1)},
		{"unexpected field", strings.TrimSuffix(valid, "}") + `,"provisionerUrl":"private-server"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RequestURI() != envPath+"/databaseRequests/primary/status" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, tc.body)
			})
			got, _, err := client.GetDatabaseOrderStatus(t.Context(), testEnv, "primary", source)
			if tc.name == "valid" {
				if err != nil || got.Phase != "Ready" || got.Revision != 5 {
					t.Fatalf("status=%+v error=%v", got, err)
				}
			} else if ExitCode(err) != 1 || got.SourceID != "" || strings.Contains(err.Error(), "private-server") {
				t.Fatalf("invalid status=%+v error=%v", got, err)
			}
		})
	}
}
