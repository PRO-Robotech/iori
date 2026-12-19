// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/wirejson"
)

func TestGetControllerAssignmentValidatesScopedSnapshot(t *testing.T) {
	const (
		empty   = `{"address":` + testAddress + `,"state":"not_requested","lastGeneration":"0"}`
		plan    = `,"planState":"usable","protectedTargetsDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`
		pending = `{"generation":"1","controllerSubjectId":"controller-a","requestedAt":"2026-12-19T10:30:00Z"}`
		active  = `{"generation":"1","controllerSubjectId":"controller-a","requestedAt":"2026-12-19T10:30:00Z","activatedAt":"2026-12-19T10:30:01Z"}`
		first   = `{"address":` + testAddress + `,"state":"pending_barrier","lastGeneration":"1","pending":` + pending + plan
		current = `{"address":` + testAddress + `,"state":"active","lastGeneration":"1","active":` + active + plan
		next    = `{"address":` + testAddress + `,"state":"pending_barrier","lastGeneration":"2","pending":` +
			`{"generation":"2","controllerSubjectId":"controller-b","requestedAt":"2026-12-19T10:30:02Z"},"active":` + active + plan
	)
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"empty", empty, 0},
		{"first pending", first, 0},
		{"active", current, 0},
		{"pending with earlier active", next, 0},
		{"positive int64 limit", strings.ReplaceAll(current, `"1"`, `"9223372036854775807"`), 0},
		{"other environment", strings.Replace(empty, testEnv, "ien-1123456789abcdefg", 1), 1},
		{"other application kind", strings.Replace(empty, testApp, testEnv, 1), 1},
		{"bad account ID", strings.Replace(empty, "acc-test", "acc/private", 1), 1},
		{"absent project ID", strings.Replace(empty, `"projectId":"prj-test",`, "", 1), 1},
		{"unknown state", strings.Replace(empty, "not_requested", "private", 1), 1},
		{"missing last generation", strings.Replace(empty, `,"lastGeneration":"0"`, "", 1), 1},
		{"duplicate last generation", strings.Replace(empty, `"lastGeneration":"0"`, `"lastGeneration":"1","lastGeneration":"0"`, 1), 1},
		{"numeric last generation", strings.Replace(empty, `"0"`, "0", 1), 1},
		{"negative last generation", strings.Replace(empty, `"0"`, `"-1"`, 1), 1},
		{"nonzero empty", strings.Replace(empty, `"0"`, `"1"`, 1), 1},
		{"empty with pending", strings.TrimSuffix(empty, "}") + `,"pending":` + pending + "}", 1},
		{"empty with plan", strings.TrimSuffix(empty, "}") + plan, 1},
		{"zero pending generation", strings.Replace(first, `"generation":"1"`, `"generation":"0"`, 1), 1},
		{"padded generation", strings.Replace(first, `"generation":"1"`, `"generation":"01"`, 1), 1},
		{"overflow last generation", strings.Replace(first, `"lastGeneration":"1"`, `"lastGeneration":"9223372036854775808"`, 1), 1},
		{"pending generation mismatch", strings.Replace(first, `"generation":"1"`, `"generation":"2"`, 1), 1},
		{"missing pending", strings.Replace(first, `,"pending":`+pending, "", 1), 1},
		{"activated pending", strings.Replace(first, pending, active, 1), 1},
		{"active generation mismatch", strings.Replace(current, `"lastGeneration":"1"`, `"lastGeneration":"2"`, 1), 1},
		{"missing active", strings.Replace(current, `,"active":`+active, "", 1), 1},
		{"active without activation time", strings.Replace(current, active, pending, 1), 1},
		{"active generation is pending", strings.Replace(next, `"generation":"1"`, `"generation":"2"`, 1), 1},
		{"activation before request", strings.Replace(current, "10:30:01Z", "10:29:59Z", 1), 1},
		{"bad controller ID", strings.Replace(first, "controller-a", "service_account:controller-a", 1), 1},
		{"plan state missing", strings.Replace(first, `,"planState":"usable"`, "", 1), 1},
		{"unexpected plan state", strings.Replace(first, "usable", "private", 1), 1},
		{"bad digest", strings.Replace(first, "sha256:", "private:", 1), 1},
		{"unexpected field", strings.TrimSuffix(first, "}") + `,"writePrecondition":"private"}`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RequestURI() != envPath+"/controllerAssignment" ||
					r.Header.Get("Authorization") != "Bearer "+testBearer || r.Header.Get(wirejson.VaultAuthorizationHeader) != "" ||
					r.Header.Get(wirejson.RegistrationAuthorizationHeader) != "" || r.Header.Get("Idempotency-Key") != "" || r.ContentLength != 0 {
					t.Error("assignment used an unexpected request")
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Request-Id", testRequest)
				_, _ = io.WriteString(w, tc.body)
			})
			t.Cleanup(client.CloseIdleConnections)
			view, meta, err := client.GetControllerAssignment(t.Context(), testEnv)
			if ExitCode(err) != tc.want || (view != nil) != (err == nil) ||
				meta.HTTPStatus != http.StatusOK || meta.RequestID != testRequest {
				t.Fatalf("assignment presence %t, metadata %+v, error %v", view != nil, meta, err)
			}
		})
	}
}

func TestGetControllerAssignmentRefusesInvalidTargetAndUntrustedTLS(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		calls.Add(1)
	}))
	t.Cleanup(server.Close)
	client, err := New(Config{Origin: server.URL, Credentials: testCredential})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	for _, invalid := range []string{"", testApp, testEnv + "/private", testEnv + "?private", strings.ToUpper(testEnv)} {
		view, meta, err := client.GetControllerAssignment(t.Context(), invalid)
		if ExitCode(err) != 2 || view != nil || meta.HTTPStatus != 0 || meta.Failure != "" {
			t.Fatalf("invalid target yielded snapshot presence %t, metadata %+v, error %v", view != nil, meta, err)
		}
	}
	view, meta, err := client.GetControllerAssignment(t.Context(), testEnv)
	if err == nil || view != nil || meta.Failure != ResponseTransportFailure || meta.HTTPStatus != 0 || calls.Load() != 0 {
		t.Fatalf("untrusted TLS yielded calls %d, snapshot presence %t, metadata %+v, error %v", calls.Load(), view != nil, meta, err)
	}
}
