// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/wirejson"
)

func TestDatabaseOrderStatusCommands(t *testing.T) {
	for _, tc := range []struct {
		name, args     string
		reasons        []string
		exit, reads    int
		stdout, stderr string
	}{
		{"describe by request", "describe database primary -o json", []string{dborderstatus.OwnerStatusNotConfigured}, 0, 1, "OwnerStatusNotConfigured", ""},
		{"describe by source", "describe database/" + dbCatalogSource, []string{dborderstatus.WaitingForResources}, 0, 1, "WaitingForResources", ""},
		{"wait unknown", "wait --for=condition=Ready database/" + dbCatalogSource + " -o json", []string{dborderstatus.OwnerStatusNotConfigured}, 10, 1, "OwnerStatusNotConfigured", "Share the environment ID"},
		{"wait after one check", "wait database primary --for condition=Ready --timeout 0 -o json", []string{dborderstatus.WaitingForPostgreSQL}, 9, 1, "WaitingForPostgreSQL", "readiness was not confirmed"},
		{"wait polls", "wait --for=condition=Ready database/" + dbCatalogSource + " --timeout 10s", []string{dborderstatus.WaitingForBinding, dborderstatus.PostgreSQLReady}, 0, 2, "PostgreSQLReady", "WaitingForBinding"},
		{"wait deadline", "wait database primary --for=condition=Ready --timeout 1s", []string{dborderstatus.WaitingForResources}, 9, 1, "", "timed out waiting"},
		{"owner failure", "wait database primary --for=condition=Ready -o json", []string{dborderstatus.ProvisioningFailed}, 7, 1, "ProvisioningFailed", "readiness was not confirmed"},
		{"owner stale in transit", "wait database primary --for=condition=Ready --timeout 0 -o json", []string{"expired-in-transit"}, 9, 1, "OwnerObservationStale", "readiness was not confirmed"},
		{"wrong source", "wait database primary --for=condition=Ready -o json", []string{"foreign-source"}, 1, 1, "", "invalid Iori database order status response"},
		{"revoked", "wait database primary --for=condition=Ready -o json", []string{dborderstatus.WaitingForResources, "revoked"}, 4, 2, "", "FORBIDDEN_ACTION"},
		{"unknown request", "describe database missing -o json", nil, 5, 0, "", "database order not found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := protojson.Marshal(databaseOrderCatalogFixture())
			if err != nil {
				t.Fatal(err)
			}
			var catalogCalls, statusCalls atomic.Int32
			configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.ContentLength != 0 ||
					r.Header.Get(wirejson.VaultAuthorizationHeader) != "" || r.Header.Get(wirejson.RegistrationAuthorizationHeader) != "" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				path := "/iori/v1/environments/" + dbCatalogEnv
				if r.URL.Path == path {
					catalogCalls.Add(1)
					fmt.Fprint(w, string(body))
					return
				}
				call := int(statusCalls.Add(1))
				if r.URL.Path != path+"/databaseRequests/primary/status" || call > len(tc.reasons) {
					t.Errorf("unexpected status request %s, count %d", r.URL.Path, call)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				reason, source := tc.reasons[call-1], dbCatalogSource
				if reason == "revoked" {
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, `{"code":7,"message":"private payload","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"FORBIDDEN_ACTION"}]}`)
					return
				}
				now := time.Now().UTC()
				observed, fresh := now.Add(-time.Second), now.Add(5*time.Second)
				switch reason {
				case "expired-in-transit":
					reason, fresh = dborderstatus.PostgreSQLReady, now.Add(time.Nanosecond)
				case "foreign-source":
					reason, source = dborderstatus.PostgreSQLReady, dbCatalogOther
				}
				phase, action := dborderstatus.Condition(reason)
				result := dborderstatus.Status{
					EnvironmentID: dbCatalogEnv, RequestID: "primary", SourceID: source,
					Class: "postgres-small", Revision: 12, Phase: phase, Reason: reason, NextAction: action, EvaluatedAt: now,
				}
				if phase != dborderstatus.Unknown {
					result.ObservedAt, result.FreshUntil = &observed, &fresh
				}
				_ = json.NewEncoder(w).Encode(result)
			}))

			var out, diag bytes.Buffer
			code := run(t.Context(), strings.Fields(tc.args+dbCatalogEnvFlag), &out, &diag)
			if code != tc.exit || catalogCalls.Load() != 1 || statusCalls.Load() != int32(tc.reads) {
				t.Fatalf("exit %d, catalog %d, status %d, stdout %q, stderr %q", code, catalogCalls.Load(), statusCalls.Load(), &out, &diag)
			}
			if (tc.stdout == "" && out.Len() != 0) || (tc.stdout != "" && !strings.Contains(out.String(), tc.stdout)) ||
				(tc.stderr == "" && diag.Len() != 0) || (tc.stderr != "" && !strings.Contains(diag.String(), tc.stderr)) ||
				strings.Contains(out.String()+diag.String(), "private") {
				t.Errorf("unexpected stdout %q or stderr %q", &out, &diag)
			}
		})
	}
}

func TestDatabaseOrderStatusRejectsInvalidSyntax(t *testing.T) {
	for _, args := range []string{
		"describe database",
		"describe database/primary" + dbCatalogEnvFlag,
		"describe database primary" + dbCatalogEnvFlag + dbCatalogEnvFlag,
		"describe database primary" + dbCatalogEnvFlag + " -o wide",
		"wait database primary" + dbCatalogEnvFlag,
		"wait database primary" + dbCatalogEnvFlag + " --for=condition=private",
		"wait database primary" + dbCatalogEnvFlag + " --for=condition=Ready --timeout=-1s",
		"wait database primary second" + dbCatalogEnvFlag + " --for=condition=Ready",
	} {
		var out, stderr bytes.Buffer
		if code := run(t.Context(), strings.Fields(args), &out, &stderr); code != 2 ||
			out.Len() != 0 || strings.Contains(stderr.String(), "private") {
			t.Errorf("%q exited %d, stdout %q, stderr %q", args, code, &out, &stderr)
		}
	}
}
