// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testCatalogApplication = `{"id":"` + testApp + `","accountId":"acc-test","projectId":"prj-test",` +
	`"name":"my-app","registration":"confirmed","createdAt":"2026-11-28T00:00:00Z"}`

func TestGetApplication(t *testing.T) {
	for _, registration := range []string{"confirmed", "pending"} {
		t.Run(registration, func(t *testing.T) {
			var calls atomic.Int32
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodGet || r.URL.RequestURI() != "/iori/v1/applications/"+testApp || r.ContentLength != 0 {
					t.Errorf("unexpected application request %s %s", r.Method, r.URL.RequestURI())
				}
				if r.Header.Get("Authorization") != "Bearer "+testBearer || r.Header.Get(vaultAuthorizationHeader) != "" ||
					r.Header.Get("Idempotency-Key") != "" {
					t.Error("application read did not use the ordinary credential and headers")
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Request-Id", testRequest)
				_, _ = w.Write([]byte(strings.Replace(testCatalogApplication, `"confirmed"`, `"`+registration+`"`, 1)))
			})
			got, meta, err := client.GetApplication(t.Context(), testApp)
			if err != nil || got.GetId() != testApp || got.GetAccountId() != "acc-test" || got.GetProjectId() != "prj-test" ||
				got.GetName() != "my-app" || got.GetRegistration() != registration || got.GetWorkloadEnrollment() != nil ||
				!got.GetCreatedAt().AsTime().Equal(time.Date(2026, time.November, 28, 0, 0, 0, 0, time.UTC)) {
				t.Fatalf("GetApplication returned %v, %v", got, err)
			}
			if calls.Load() != 1 || meta.HTTPStatus != http.StatusOK || meta.RequestID != testRequest {
				t.Fatalf("GetApplication made %d requests and returned metadata %+v", calls.Load(), meta)
			}
		})
	}
}

func TestGetApplicationRejectsInvalidIDBeforeRequest(t *testing.T) {
	client := newTestClient(t, func(http.ResponseWriter, *http.Request) {
		t.Error("invalid application ID reached Iori")
	})
	client.credentials = func(context.Context) (Credential, error) {
		t.Error("invalid application ID requested a credential")
		return Credential{}, nil
	}
	for _, id := range []string{"", testEnv, "my-app", testApp + "/other", testApp + "?workloadEnrollmentOperationId=" + testOperation} {
		if got, meta, err := client.GetApplication(t.Context(), id); got != nil || meta.HTTPStatus != 0 || ExitCode(err) != 2 {
			t.Errorf("GetApplication(%q) returned %v, %+v, %v", id, got, meta, err)
		}
	}
}

func TestGetApplicationRejectsInvalidResponse(t *testing.T) {
	for _, tc := range []struct {
		name, old, replacement string
	}{
		{name: "different application", old: testApp, replacement: "iap-1123456789abcdefg"},
		{name: "invalid account", old: "acc-test", replacement: "other/account"},
		{name: "invalid project", old: "prj-test", replacement: ""},
		{name: "invalid name", old: "my-app", replacement: "Invalid_Name"},
		{name: "unknown registration", old: "confirmed", replacement: "registered"},
		{name: "missing time", old: `,"createdAt":"2026-11-28T00:00:00Z"`, replacement: ""},
		{name: "out of contract time", old: "2026-11-28T00:00:00Z", replacement: "2026-11-28T01:00:00+01:00"},
		{name: "unknown field", old: "}", replacement: `,"extra":true}`},
		{name: "unsolicited enrollment", old: "}", replacement: `,"workloadEnrollment":{"operationId":"` + testOperation + `"}}`},
		{name: "null enrollment", old: "}", replacement: `,"workloadEnrollment":null}`},
		{name: "null enrollment alias", old: "}", replacement: `,"workload_enrollment":null}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Request-Id", testRequest)
				_, _ = w.Write([]byte(strings.Replace(testCatalogApplication, tc.old, tc.replacement, 1)))
			})
			got, meta, err := client.GetApplication(t.Context(), testApp)
			if got != nil || ExitCode(err) != 1 || meta.HTTPStatus != http.StatusOK || meta.RequestID != testRequest {
				t.Fatalf("GetApplication returned %v, %+v, %v", got, meta, err)
			}
		})
	}
}
