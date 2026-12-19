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
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func TestProjectStatusScope(t *testing.T) {
	t.Setenv("IORI_PROFILE", "selected")
	prefix := "project status --operation " + adminProjectOperation
	for _, tc := range []struct {
		suffix, profile, output string
	}{
		{"", "selected", "table"},
		{" --profile another -o json", "another", "json"},
	} {
		cmd, err := parseCommand(strings.Fields(prefix + tc.suffix))
		if err != nil || cmd.name != "project status" || cmd.profile != tc.profile ||
			cmd.operationID != adminProjectOperation || cmd.output != tc.output {
			t.Fatalf("unexpected project status parse result: %+v, %v", cmd, err)
		}
	}
	for _, line := range []string{
		"project status", "project status --operation=",
		"project status --operation ior00000000000000001",
		"project status --operation " + adminProjectOperation + "/../outside",
		prefix + " --operation " + adminProjectOperation, prefix + " --intent-file should-not-open",
		prefix + " --account " + adminProjectAccount, prefix + " --wait",
		prefix + " --profile ../outside", prefix + " -o name", prefix + " extra",
	} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields(line), &out, &diag); code != 2 || out.Len() != 0 ||
			!strings.Contains(diag.String(), "iori project status") || strings.Contains(diag.String(), "outside") {
			t.Fatalf("invalid project status input returned %d, diagnostic %q", code, diag.String())
		}
	}
}

func testProjectStatusCLI(t *testing.T, profile string, hook *atomic.Pointer[http.HandlerFunc], lostMembership *atomic.Bool) {
	t.Helper()
	lostMembership.Store(true)
	defer lostMembership.Store(false)

	base := fmt.Sprintf(`{"id":%q,"description":"Create project site","principalType":"user","principalId":%q,"createdBy":%q,"principalDisplayName":"private-display","metadata":{"@type":"type.googleapis.com/kaname.cloud.iam.v1.CreateProjectMetadata","accountId":%q,"projectId":%q}`,
		adminProjectOperation, adminProjectUserID, adminProjectUserID, adminProjectAccount, adminProjectFixtureID)
	for _, tc := range []struct {
		name, format, body string
		want               ioriclient.KanameProjectCreateStatus
		code               int
	}{
		{"pending", "json", base + `,"done":false}`, ioriclient.KanameProjectCreatePending, 0},
		{"pending-table", "table", base + `,"done":false}`, ioriclient.KanameProjectCreatePending, 0},
		{"failed", "json", base + `,"done":true,"error":{"code":6,"message":"private-error"}}`, ioriclient.KanameProjectCreateFailed, 6},
		{"succeeded", "json", base + fmt.Sprintf(`,"done":true,"response":{"@type":"type.googleapis.com/kaname.cloud.iam.v1.Project","id":%q,"name":"site","description":"private-description","accountId":%q}}`,
			adminProjectFixtureID, adminProjectAccount), ioriclient.KanameProjectCreateSucceeded, 0},
		{"wrong-type", "json", strings.Replace(base, "CreateProjectMetadata", "UpdateProjectMetadata", 1) + "}", "", 1},
		{"missing", "json", "", "", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads atomic.Int32
			var handler http.HandlerFunc = func(w http.ResponseWriter, r *http.Request) {
				reads.Add(1)
				if r.Method != http.MethodGet || r.URL.RequestURI() != "/operations/"+adminProjectOperation || r.ContentLength != 0 {
					t.Error("status used an unexpected Kaname exchange")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if tc.body == "" {
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, "private-error")
					return
				}
				_, _ = io.WriteString(w, tc.body)
			}
			hook.Store(&handler)
			defer hook.Store(nil)
			var out, diag bytes.Buffer
			ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, "/work/session-test")
			code := run(ctx, []string{"project", "status", "--operation", adminProjectOperation, "--profile", profile, "-o", tc.format}, &out, &diag)
			if code != tc.code || reads.Load() != 1 || strings.Contains(out.String()+diag.String(), "private-") {
				t.Fatalf("unexpected status report after %d reads: exit %d, %s", reads.Load(), code, &diag)
			}
			if tc.want == "" {
				if out.Len() != 0 || diag.Len() == 0 {
					t.Fatal("unverified response produced a receipt")
				}
				return
			}
			if diag.Len() != 0 {
				t.Fatal("status receipt was mixed with a diagnostic in the tunnel")
			}
			if tc.format == "table" {
				for _, column := range []string{"site", adminProjectAccount, adminProjectFixtureID, adminProjectOperation, string(tc.want)} {
					if !strings.Contains(out.String(), column) {
						t.Fatalf("table is missing the verified value %q", column)
					}
				}
				return
			}
			var ticket ioriclient.KanameProjectCreateTicket
			if json.Unmarshal(out.Bytes(), &ticket) != nil || ticket.Status != tc.want || ticket.Name != "site" ||
				ticket.OperationID != adminProjectOperation || ticket.ProjectID != adminProjectFixtureID || ticket.AccountID != adminProjectAccount {
				t.Fatal("missing exact status receipt")
			}
			if tc.want == ioriclient.KanameProjectCreateSucceeded {
				if ticket.Result == nil || *ticket.Result != (ioriclient.KanameProject{ID: ticket.ProjectID, AccountID: ticket.AccountID, Name: ticket.Name}) {
					t.Fatal("missing verified project result")
				}
			} else if ticket.Result != nil {
				t.Fatal("status disclosed a project result without verified completion")
			}
		})
	}
}

type projectStatusHintRecorder struct {
	bytes.Buffer
	hint string
	seen *atomic.Bool
}

func (r *projectStatusHintRecorder) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(r.hint)) {
		r.seen.Store(true)
	}
	return r.Buffer.Write(p)
}
