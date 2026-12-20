// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestReadDatabaseRegistrationChecksExactCoordinatesAndTimestamp(t *testing.T) {
	scope := DatabaseRegistrationScope{
		Address: &ioriv1.EnvironmentAddress{
			AccountId: "acc00000000000000001", ProjectId: "prj00000000000000001",
			ApplicationId: testApp, EnvironmentId: testEnv,
		},
		SourceID: "db-" + strings.Repeat("a", 64), ServiceAccountID: "sva00000000000000001", BindingID: "acb00000000000000001",
	}
	expectedQuery := url.Values{
		"account_id": {scope.Address.GetAccountId()}, "project_id": {scope.Address.GetProjectId()},
		"application_id": {scope.Address.GetApplicationId()}, "environment_id": {scope.Address.GetEnvironmentId()},
		"service_account_id": {scope.ServiceAccountID}, "access_binding_id": {scope.BindingID},
	}.Encode()
	const timestamp = "2025-10-09T08:53:20.123456Z"
	const version = "initial-1760000000123456"
	const marker = "private-response-value"
	for _, tc := range []struct {
		name, field string
		replacement any
		transform   func(string) string
		status      int
		wantCode    int
	}{
		{name: "exact current registration"},
		{name: "different source", field: "sourceId", replacement: "db-" + strings.Repeat("b", 64), wantCode: 1},
		{name: "different account", field: "accountId", replacement: "acc00000000000000002", wantCode: 1},
		{name: "different project", field: "projectId", replacement: "prj00000000000000002", wantCode: 1},
		{name: "different application", field: "applicationId", replacement: "iap-00000000000000002", wantCode: 1},
		{name: "different environment", field: "environmentId", replacement: "ien-00000000000000002", wantCode: 1},
		{name: "different service account", field: "serviceAccountId", replacement: "sva00000000000000002", wantCode: 1},
		{name: "different binding", field: "accessBindingId", replacement: "acb00000000000000002", wantCode: 1},
		{name: "different field", field: "private", replacement: marker, wantCode: 1},
		{name: "timestamp missing", field: "version", replacement: nil, wantCode: 1},
		{name: "timestamp type", field: "version", replacement: 1760000000123456, wantCode: 1},
		{name: "timestamp rounding loses precision", field: "version", replacement: "2025-10-09T08:53:20.123456001Z", wantCode: 1},
		{name: "timestamp cannot be zero", field: "version", replacement: "1970-01-01T00:00:00Z", wantCode: 1},
		{name: "invalid timestamp", field: "version", replacement: marker, wantCode: 1},
		{name: "malformed JSON", transform: func(s string) string { return s[:len(s)-1] }, wantCode: 1},
		{name: "duplicate field", transform: func(s string) string {
			return s[:len(s)-1] + `,"version":"` + timestamp + `"}`
		}, wantCode: 1},
		{name: "wrong login", status: http.StatusUnauthorized, wantCode: 3},
		{name: "denied", status: http.StatusForbidden, wantCode: 4},
		{name: "older runtime", status: http.StatusNotImplemented, wantCode: 5},
		{name: "missing registration", status: http.StatusNotFound, wantCode: 5},
		{name: "unavailable registration authority", status: http.StatusServiceUnavailable, wantCode: 10},
		{name: "unexpected redirect", status: http.StatusFound, wantCode: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reply := map[string]any{
				"sourceId": scope.SourceID, "accountId": scope.Address.GetAccountId(), "projectId": scope.Address.GetProjectId(),
				"applicationId": scope.Address.GetApplicationId(), "environmentId": scope.Address.GetEnvironmentId(),
				"serviceAccountId": scope.ServiceAccountID, "accessBindingId": scope.BindingID, "version": timestamp,
			}
			if tc.replacement != nil {
				reply[tc.field] = tc.replacement
			} else if tc.field != "" {
				delete(reply, tc.field)
			}
			raw, err := json.Marshal(reply)
			if err != nil {
				t.Fatal(err)
			}
			body := string(raw)
			if tc.transform != nil {
				body = tc.transform(body)
			}
			var reads atomic.Int32
			client := workloadGrantTestKaname(t, func(w http.ResponseWriter, r *http.Request) {
				reads.Add(1)
				if r.Method != http.MethodGet || r.URL.Path != databaseRegistrationReadPath+scope.SourceID ||
					r.URL.RawQuery != expectedQuery || r.ContentLength != 0 || r.Header.Get("Idempotency-Key") != "" {
					t.Error("the request did not use the exact read-only PostgreSQL route")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if tc.status != 0 {
					w.Header().Set("Location", "/must-not-follow")
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(`{"message":"` + marker + `"}`))
					return
				}
				_, _ = w.Write([]byte(body))
			})
			got, err := client.ReadDatabaseRegistration(t.Context(), scope, workloadGrantFixtureSubject)
			if tc.wantCode == 0 {
				if got != version || err != nil {
					t.Fatalf("exact version = %q, error = %v", got, err)
				}
			} else if got != "" || err == nil || ExitCode(err) != tc.wantCode || strings.Contains(err.Error(), marker) {
				t.Fatalf("unsafe or unclassified result = %q, %v", got, err)
			}
			if reads.Load() != 1 {
				t.Fatalf("issued %d requests for one exact read", reads.Load())
			}
		})
	}
}

func TestReadDatabaseRegistrationRejectsInvalidCoordinatesAndForeignBearer(t *testing.T) {
	client := workloadGrantTestKaname(t, func(http.ResponseWriter, *http.Request) {
		t.Error("invalid scope or mismatched bearer issued an HTTP request")
	})
	scope := DatabaseRegistrationScope{
		Address: &ioriv1.EnvironmentAddress{
			AccountId: "acc00000000000000001", ProjectId: "prj00000000000000001",
			ApplicationId: testApp, EnvironmentId: testEnv,
		},
		SourceID: "db-" + strings.Repeat("a", 64), ServiceAccountID: "sva00000000000000001", BindingID: "acb00000000000000001",
	}
	if version, err := client.ReadDatabaseRegistration(t.Context(), scope, "user:usr00000000000000002"); version != "" || ExitCode(err) != 3 {
		t.Fatalf("foreign subject obtained a registration version %q, %v", version, err)
	}
	scope.SourceID += "/other"
	if version, err := client.ReadDatabaseRegistration(t.Context(), scope, workloadGrantFixtureSubject); version != "" || ExitCode(err) != 2 {
		t.Fatalf("invalid coordinates obtained a registration version %q, %v", version, err)
	}
}
