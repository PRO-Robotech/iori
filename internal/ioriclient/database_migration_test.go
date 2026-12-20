// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	migrationDatabaseEnv = "ien-0123456789abcdefh"
	migrationTarget      = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	migrationDecision    = "40a03bdc-b55f-4944-97dd-dc8a43aecae8"
	migrationPreviewJSON = `{"environmentId":"` + testEnv + `","componentId":"migrate","runKey":"CreateTable.v1","revision":"9007199254740993",` +
		`"specDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",` +
		`"imageDigest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",` +
		`"databaseEnvironmentId":"` + migrationDatabaseEnv + `","requestId":"primary",` +
		`"sourceId":"db-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",` +
		`"registeredVersion":"initial-1796428800000000","targetDigest":"` + migrationTarget + `"}`
	migrationApprovalJSON = `{"environmentId":"` + testEnv + `","targetDigest":"` + migrationTarget + `","decisionId":"` + migrationDecision +
		`","issuedAt":"2026-12-20T11:00:00Z","expiresAt":"2026-12-20T11:05:00Z"}`
)

func TestDatabaseMigrationPreview(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		checkMigrationRequest(t, r, http.MethodGet, envPath+"/databaseMigration", "")
		if r.ContentLength != 0 {
			t.Error("preview sent a request body")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, migrationPreviewJSON)
	})
	got, meta, err := client.GetDatabaseMigration(t.Context(), testEnv)
	if err != nil || meta.HTTPStatus != http.StatusOK || got.EnvironmentID != testEnv || got.DatabaseEnvironmentID != migrationDatabaseEnv ||
		got.TargetDigest != migrationTarget || got.Revision != "9007199254740993" || got.RunKey != "CreateTable.v1" ||
		got.RegisteredVersion != "initial-1796428800000000" {
		t.Fatalf("preview did not preserve the exact public target: %+v, %v", got, err)
	}
}

func TestDatabaseMigrationPreviewRejectsOtherAddressAndInvalidJSON(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"different Job environment", `"environmentId":"` + testEnv + `"`, `"environmentId":"` + migrationDatabaseEnv + `"`},
		{"Job owns database", `"databaseEnvironmentId":"` + migrationDatabaseEnv + `"`, `"databaseEnvironmentId":"` + testEnv + `"`},
		{"missing field", `,"componentId":"migrate"`, ""},
		{"unknown field", `"componentId":"migrate"`, `"componentId":"migrate","other":"private response"`},
		{"duplicate field", `"componentId":"migrate"`, `"componentId":"migrate","componentId":"migrate"`},
		{"different key case", `"componentId"`, `"ComponentId"`},
		{"numeric revision", `"9007199254740993"`, `9007199254740993`},
		{"revision overflow", `"9007199254740993"`, `"9223372036854775808"`},
		{"noncanonical revision", `"9007199254740993"`, `"012"`},
		{"null field", `"migrate"`, `null`},
		{"empty run key", `"CreateTable.v1"`, `""`},
		{"noncanonical source", `"sourceId":"db-`, `"sourceId":"other-`},
		{"noncanonical version", `"initial-1796428800000000"`, `"initial-01796428800000000"`},
		{"noncanonical digest", migrationTarget, strings.ToUpper(migrationTarget)},
		{"trailing value", `"` + migrationTarget + `"}`, `"` + migrationTarget + `"} {}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				checkMigrationRequest(t, r, http.MethodGet, envPath+"/databaseMigration", "")
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, strings.Replace(migrationPreviewJSON, tc.from, tc.to, 1))
			})
			if got, _, err := client.GetDatabaseMigration(t.Context(), testEnv); got != (DatabaseMigrationPreview{}) || err == nil ||
				ExitCode(err) != 1 || strings.Contains(err.Error(), "private response") {
				t.Fatalf("invalid preview accepted: %+v, %v", got, err)
			}
		})
	}
}

func TestDatabaseMigrationApprovalExactRetry(t *testing.T) {
	var calls atomic.Int32
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		checkMigrationRequest(t, r, http.MethodPost, envPath+"/databaseMigration:approve", migrationDecision)
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != `{"targetDigest":"`+migrationTarget+`","decisionId":"`+migrationDecision+`"}` ||
			r.Header.Get("Content-Type") != "application/json" {
			t.Error("approval changed the immutable request body")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, migrationApprovalJSON)
	})
	var first DatabaseMigrationApproval
	for i := range 2 {
		got, meta, err := client.ApproveDatabaseMigration(t.Context(), testEnv, migrationTarget, migrationDecision)
		if err != nil || meta.HTTPStatus != http.StatusOK || got.EnvironmentID != testEnv || got.TargetDigest != migrationTarget ||
			got.DecisionID != migrationDecision || got.IssuedAt != "2026-12-20T11:00:00Z" || got.ExpiresAt != "2026-12-20T11:05:00Z" {
			t.Fatalf("approval did not return the original public receipt: %+v, %v", got, err)
		}
		if i == 0 {
			first = got
		} else if got != first {
			t.Fatal("the exact retry did not preserve its receipt")
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("wanted one exchange per invocation, got %d", calls.Load())
	}
}

func TestDatabaseMigrationApprovalRejectsMismatchedReceipt(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"different Job environment", testEnv, migrationDatabaseEnv},
		{"different target", migrationTarget, strings.ReplaceAll(migrationTarget, "d", "e")},
		{"different decision", migrationDecision, "60a03bdc-b55f-4944-97dd-dc8a43aecae8"},
		{"missing issuance", `,"issuedAt":"2026-12-20T11:00:00Z"`, ""},
		{"duplicate issuance", `"issuedAt":"2026-12-20T11:00:00Z"`, `"issuedAt":"2026-12-20T11:00:00Z","issuedAt":"2026-12-20T11:00:00Z"`},
		{"UTC required", "11:05:00Z", "11:05:00+00:00"},
		{"second precision required", "11:05:00Z", "11:05:00.000Z"},
		{"empty window", "11:05:00Z", "11:00:00Z"},
		{"backwards window", "11:05:00Z", "10:59:59Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				checkMigrationRequest(t, r, http.MethodPost, envPath+"/databaseMigration:approve", migrationDecision)
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, strings.Replace(migrationApprovalJSON, tc.from, tc.to, 1))
			})
			if got, _, err := client.ApproveDatabaseMigration(t.Context(), testEnv, migrationTarget, migrationDecision); got != (DatabaseMigrationApproval{}) ||
				!errors.Is(err, ErrAmbiguous) || ExitCode(err) != 10 {
				t.Fatalf("unverified receipt did not fail closed: %+v, %v", got, err)
			}
		})
	}
}

func TestDatabaseMigrationRejectsInvalidRequestLocally(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("invalid migration request reached the API")
		w.WriteHeader(http.StatusBadRequest)
	})
	if _, _, err := client.GetDatabaseMigration(t.Context(), testEnv+"/wrong"); ExitCode(err) != 2 {
		t.Fatalf("invalid preview target returned %v", err)
	}
	for _, fields := range [][3]string{
		{testEnv + "?other=1", migrationTarget, migrationDecision},
		{testEnv, strings.ToUpper(migrationTarget), migrationDecision},
		{testEnv, migrationTarget, strings.ToUpper(migrationDecision)},
		{testEnv, migrationTarget, "40a03bdc-b55f-3944-97dd-dc8a43aecae8"},
	} {
		if _, _, err := client.ApproveDatabaseMigration(t.Context(), fields[0], fields[1], fields[2]); ExitCode(err) != 2 {
			t.Fatalf("invalid approval input returned %v", err)
		}
	}
}

func checkMigrationRequest(t *testing.T, r *http.Request, method, path, decisionID string) {
	t.Helper()
	if r.Method != method || r.URL.RequestURI() != path || r.Header.Get("Authorization") != "Bearer "+testBearer ||
		r.Header.Get("Idempotency-Key") != decisionID || r.Header.Get("X-Iori-Vault-Authorization") != "" ||
		r.Header.Get("X-Iori-Registration-Authorization") != "" {
		t.Errorf("migration request escaped its method, path, or credential at %s %s", r.Method, r.URL.RequestURI())
	}
}
