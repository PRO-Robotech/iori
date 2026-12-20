//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	migrationEnv       = reservationEnv
	migrationPath      = "/iori/v1/environments/" + migrationEnv + "/databaseMigration"
	migrationTarget    = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	migrationRevision  = "9007199254740993"
	migrationIssuedAt  = "2026-12-20T11:00:00Z"
	migrationExpiresAt = "2026-12-20T11:05:00Z"
)

func TestDatabaseMigrationThroughAttachedAdmin(t *testing.T) {
	f := newFirstApplyFixture(t)
	var out, diag bytes.Buffer
	var decisionID string
	var approval ioriclient.DatabaseMigrationApproval
	profile, signIn := configureFirstDeploymentAdmin(t, f, func(w http.ResponseWriter, r *http.Request) bool {
		switch r.Method + " " + r.URL.Path {
		case "GET /iori/v1/environments":
			f.count["migrationLookup"]++
			q := r.URL.Query()
			if q.Get("applicationId") != reservationApp || q.Get("filter") != `name="migration"` || r.Header.Get("Idempotency-Key") != "" {
				t.Error("migration looked outside the current application or exact name")
			}
			fmt.Fprintf(w, `{"environments":[{"id":%q,"accountId":%q,"projectId":%q,"applicationId":%q,`+
				`"name":"migration","registration":"confirmed","createdAt":%q}]}`,
				migrationEnv, adminProjectAccount, adminProjectFixtureID, reservationApp, firstApplyTestTime)
		case "GET " + migrationPath:
			f.count["migrationPreview"]++
			if r.URL.RawQuery != "" || r.ContentLength != 0 || r.Header.Get("Idempotency-Key") != "" {
				t.Error("preview attempted to send a decision")
			}
			_ = json.NewEncoder(w).Encode(ioriMigrationPreviewForTest())
		case "POST " + migrationPath + ":approve":
			body, err := io.ReadAll(r.Body)
			if r.URL.RawQuery != "" || err != nil {
				t.Error("unexpected migration approval request")
			}
			id := r.Header.Get("Idempotency-Key")
			if !jwsv1.ValidJTI(id) || string(body) != fmt.Sprintf(`{"targetDigest":%q,"decisionId":%q}`, migrationTarget, id) {
				t.Error("approval did not preserve the target and decision in the body and header")
			}
			switch f.mutation("migrationApprove", r, body) {
			case 1:
				approval = ioriclient.DatabaseMigrationApproval{
					EnvironmentID: migrationEnv, TargetDigest: migrationTarget, DecisionID: id,
					IssuedAt: migrationIssuedAt, ExpiresAt: migrationExpiresAt,
				}
				// The decision was recorded before the HTTPS response was lost.
				panic(http.ErrAbortHandler)
			case 2:
				_ = json.NewEncoder(w).Encode(approval)
			case 3:
				w.WriteHeader(http.StatusConflict)
				fmt.Fprint(w, `{"code":10,"message":"private response","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo",`+
					`"domain":"iori.kacho.cloud","reason":"SPEC_CONFLICT"}]}`)
			default:
				t.Error("migration sent an unexpected extra approval")
				w.WriteHeader(http.StatusBadRequest)
			}
		default:
			return false
		}
		return true
	})
	root := protectedFixtureDir(t)
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, root)
	assertOutput := func(output, diagnostic string) {
		t.Helper()
		if (output == "" && out.Len() != 0) || !strings.Contains(out.String(), output) || !strings.Contains(diag.String(), diagnostic) ||
			strings.Contains(out.String()+diag.String(), "private response") {
			t.Fatalf("wanted %q and %q, got %q and %q", output, diagnostic, &out, &diag)
		}
		out.Reset()
		diag.Reset()
	}
	retry := func() string {
		return "database migration approve --env env/" + migrationEnv + " --target-digest " + migrationTarget + " --decision-id " + decisionID + " -o json\n"
	}
	script := firstApplyScript{steps: []func() string{
		func() string {
			signIn()
			return "database migration preview --env env/migration\n"
		},
		func() string {
			assertOutput("", "Select a project")
			return "database migration preview --env env/" + migrationEnv + " -o json\n"
		},
		func() string {
			assertOutput(`"revision":"`+migrationRevision+`"`, "")
			return "context use --project project/" + adminProjectFixtureID + " --app app/api -o name\n"
		},
		func() string {
			assertOutput("app/"+reservationApp, "")
			return "database migration preview --env env/migration\n"
		},
		func() string {
			if !strings.Contains(out.String(), "TARGET DIGEST") || !strings.Contains(out.String(), "env/"+migrationEnv) {
				t.Fatal("preview table omitted the exact Job and target")
			}
			assertOutput(migrationTarget, "")
			return "database migration approve --env env/migration --target-digest " + migrationTarget + "\n"
		},
		func() string {
			f.mu.Lock()
			decisionID = f.keys["migrationApprove"]
			calls := f.count["migrationApprove"]
			f.mu.Unlock()
			if calls != 1 || !jwsv1.ValidJTI(decisionID) || !strings.Contains(diag.String(), "Migration decision ID "+decisionID) {
				t.Fatal("lost approval did not leave one exact recovery ID")
			}
			assertOutput("", "--env env/"+migrationEnv+" --target-digest "+migrationTarget+" --decision-id "+decisionID+". The original expiry applies.")
			return retry()
		},
		func() string {
			var got ioriclient.DatabaseMigrationApproval
			if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.EnvironmentID != migrationEnv || got.TargetDigest != migrationTarget ||
				got.DecisionID != decisionID || got.IssuedAt != migrationIssuedAt || got.ExpiresAt != migrationExpiresAt {
				t.Fatalf("retry did not return the original expiry and identity: %q", &out)
			}
			assertOutput(migrationExpiresAt, "Migration decision ID "+decisionID)
			return retry()
		},
		func() string {
			if strings.Contains(diag.String(), "For an exact retry") || !strings.Contains(diag.String(), "SPEC_CONFLICT") {
				t.Fatalf("expired decision offered recovery or hid the conflict: %q", &diag)
			}
			assertOutput("", "database migration preview --env env/"+migrationEnv)
			return "exit\n"
		},
	}}
	if code := adminSession(ctx, root, profile, &script, &out, &diag); code != 6 {
		t.Fatalf("admin console exited with %d, want the conflict code", code)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.count["migrationPreview"] != 2 || f.count["migrationLookup"] != 2 || f.count["migrationApprove"] != 3 {
		t.Fatalf("unexpected catalog, preview, or approval calls: %+v", f.count)
	}
	if dirs, err := os.ReadDir(root); err != nil || len(dirs) != 0 {
		t.Fatal("the console left its private workspace behind")
	}
}

func TestDatabaseMigrationCLIRejectsMissingOrUnverifiedInput(t *testing.T) {
	for _, line := range []string{
		"database migrate --env env/migration",
		"database migration approve --env env/migration",
		"database migration approve --env env/migration --target-digest SHA256:private",
		"database migration approve --env env/migration --target-digest " + migrationTarget + " --decision-id 40A03BDC-B55F-4944-97DD-DC8A43AECAE8",
		"database migration approve --env env/migration --target-digest " + migrationTarget + " --decision-id=",
		"database migration approve --env env/migration --env env/other --target-digest " + migrationTarget,
		"database migration approve --env env/migration --target-digest " + migrationTarget + " --target-digest " + migrationTarget,
		"database migration preview --env env/ien-invalid",
		"database migration preview --env env/migration --target-digest " + migrationTarget,
		"database migration preview --env env/migration -o yaml",
	} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields(line), &out, &diag); code != 2 || out.Len() != 0 || strings.Contains(diag.String(), "private") {
			t.Errorf("invalid selection or decision exited %d, stdout %q, stderr %q", code, &out, &diag)
		}
	}
}

func TestDatabaseMigrationHelp(t *testing.T) {
	for _, line := range []string{"help database", "help database migration", "database migration approve --help", "help database migration approve"} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields(line), &out, &diag); code != 0 || !strings.Contains(out.String(), "--target-digest") || diag.Len() != 0 {
			t.Errorf("migration help failed for %q with %d, stdout %q, stderr %q", line, code, &out, &diag)
		}
	}
}

func ioriMigrationPreviewForTest() ioriclient.DatabaseMigrationPreview {
	return ioriclient.DatabaseMigrationPreview{
		EnvironmentID: migrationEnv, ComponentID: "migrate", RunKey: "CreateTable.v1", Revision: migrationRevision, SpecDigest: firstApplyTestDigest,
		ImageDigest: "sha256:" + strings.Repeat("b", 64), DatabaseEnvironmentID: copySourceEnv, RequestID: "notes-db", SourceID: dbCatalogSource,
		RegisteredVersion: "initial-1796428800000000", TargetDigest: migrationTarget,
	}
}
