// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestAuditEventsRequiresExactScopeAndResponseShape(t *testing.T) {
	const event = `{"eventId":"11111111-1111-4111-8111-111111111111","requestId":"` + testRequest +
		`","operationId":"` + testOperation + `","eventAt":"2026-12-16T20:00:00.123Z",` +
		`"subjectId":"user","clientId":"cli","action":"ReplaceSpec","outcome":"saved","revision":"2","address":` + testAddress + `}`
	const page = `{"auditEvents":[` + event + `]}`
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"mutation event", page, 0},
		{"unsupported action", strings.Replace(page, "ReplaceSpec", "Unexpected", 1), 1},
		{"wrong outcome", strings.Replace(page, "saved", "requested", 1), 1},
		{"duplicate event", `{"auditEvents":[` + event + "," + event + "]}", 1},
		{"status without generation", strings.NewReplacer("ReplaceSpec", "ReportStatus", "saved", "accepted").Replace(page), 1},
		{"timestamp precision", strings.Replace(page, ".123Z", ".123456Z", 1), 1},
		{"wrong environment", strings.Replace(page, testEnv, "ien-1123456789abcdefg", 1), 1},
		{"unexpected property", strings.Replace(page, `"revision":"2"`, `"value":"untrusted"`, 1), 1},
		{"absent required array", "{}", 1},
		{"null events", `{"auditEvents":[null]}`, 1},
		{"empty token", `{"auditEvents":[],"nextPageToken":""}`, 1},
		{"invalid event ID", strings.Replace(page, "11111111-1111-4111-8111-111111111111", "invalid", 1), 1},
		{"invalid revision", strings.Replace(page, `"revision":"2"`, `"revision":"0"`, 1), 1},
		{"invalid operation ID", strings.Replace(page, testOperation, "invalid", 1), 1},
		{"operation on read event", strings.Replace(page, "ReplaceSpec", "ReadSecretValue", 1), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RequestURI() != envPath+"/auditEvents" {
					t.Errorf("unexpected audit request %s %s", r.Method, r.URL.RequestURI())
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, tc.body)
			})
			defer client.CloseIdleConnections()
			result, _, err := client.ListAuditEvents(t.Context(), testEnv, CatalogPage{})
			if ExitCode(err) != tc.want || (result != nil) != (err == nil) {
				t.Fatalf("audit list returned page presence %t and error %v", result != nil, err)
			}
		})
	}
}
