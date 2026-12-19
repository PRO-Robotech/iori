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
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc/codes"
)

const (
	teamCLIName          = "platform-team"
	teamCLIEmail         = "new.member+iori@example.test"
	teamCLIAccount       = "acc00000000000000011"
	teamCLIProject       = "prj00000000000000011"
	teamCLICandidate     = "usr00000000000000011"
	teamCLIConfirmedUser = "usr00000000000000012"
	teamCLIMembership    = "mbr-0123456789abcdef0"
	teamCLIAccountOp     = "iop00000000000000011"
	teamCLIMemberOp      = "iop00000000000000012"
	teamCLIPrivate       = "private-team-fixture"
)

type teamCLIAction struct {
	kind, verb, path, operation string
	arguments                   []string
	request, result             map[string]string
	pending, completed, failed  string
}

func testTeamCLI(t *testing.T, profile, dir string, hook *atomic.Pointer[http.HandlerFunc], lostMembership *atomic.Bool) {
	t.Helper()
	emailFile := filepath.Join(dir, "invite-test-email.txt")
	writeFixture(t, emailFile, []byte(teamCLIEmail+"\n"))
	accountOp := teamCLIOperation(teamCLIAccountOp, "Create account "+teamCLIName, fmt.Sprintf(`{"@type":"type.googleapis.com/kaname.cloud.iam.v1.CreateAccountMetadata","accountId":%q,"defaultProjectId":%q}`, teamCLIAccount, teamCLIProject))
	memberOp := teamCLIOperation(teamCLIMemberOp, "Create membership of "+teamCLIEmail+" in account "+adminProjectAccount, fmt.Sprintf(`{"@type":"type.googleapis.com/kaname.cloud.iam.v1.CreateMembershipMetadata","accountId":%q,"userId":%q}`, adminProjectAccount, teamCLICandidate))
	for _, action := range []teamCLIAction{
		{
			kind: "account", verb: "create", path: "/iam/v1/accounts", operation: teamCLIAccountOp,
			arguments: []string{"--name", teamCLIName},
			request:   map[string]string{"name": teamCLIName},
			result:    map[string]string{"accountId": teamCLIAccount, "defaultProjectId": teamCLIProject},
			pending:   accountOp + `,"done":false}`,
			completed: accountOp + fmt.Sprintf(`,"done":true,"response":{"@type":"type.googleapis.com/kaname.cloud.iam.v1.Account","id":%q,"name":%q,"ownerUserId":%q,"description":%q,"labels":{"hidden":%q}}}`, teamCLIAccount, teamCLIName, adminProjectUserID, teamCLIPrivate, teamCLIPrivate),
			failed:    accountOp + fmt.Sprintf(`,"done":true,"error":{"code":6,"message":%q}}`, teamCLIPrivate),
		},
		{
			kind: "member", verb: "invite", path: "/iam/v1/memberships", operation: teamCLIMemberOp,
			arguments: []string{"--account", adminProjectAccount, "--email-file", emailFile},
			request:   map[string]string{"accountId": adminProjectAccount, "email": teamCLIEmail},
			result:    map[string]string{"accountId": adminProjectAccount, "membershipId": teamCLIMembership, "userId": teamCLIConfirmedUser, "state": "PENDING"},
			pending:   memberOp + `,"done":false}`,
			completed: memberOp + fmt.Sprintf(`,"done":true,"response":{"@type":"type.googleapis.com/kaname.cloud.iam.v1.Membership","id":%q,"accountId":%q,"userId":%q,"state":"PENDING","accountName":%q,"invitedBy":%q}}`, teamCLIMembership, adminProjectAccount, teamCLIConfirmedUser, teamCLIPrivate, adminProjectUserID),
			failed:    memberOp + fmt.Sprintf(`,"done":true,"error":{"code":%d,"message":%q}}`, codes.PermissionDenied, teamCLIEmail+" "+teamCLIPrivate),
		},
	} {
		t.Run(action.kind+" CLI", func(t *testing.T) {
			testTeamActionCLI(t, action, profile, dir, hook, lostMembership)
		})
	}
}

// The server observes this flag at the first poll. Checking the final
// output alone cannot distinguish a timely notice from a late one.
type teamNotice struct {
	want string
	seen atomic.Bool
}

func (n *teamNotice) Write(raw []byte) (int, error) {
	if strings.Contains(string(raw), n.want) {
		n.seen.Store(true)
	}
	return len(raw), nil
}

func testTeamActionCLI(t *testing.T, action teamCLIAction, profile, dir string, hook *atomic.Pointer[http.HandlerFunc], lostMembership *atomic.Bool) {
	t.Helper()
	scenarios := []string{"resume", "unknown", "denied", "failed"}
	if action.kind == "member" {
		scenarios = append(scenarios, "deadline")
	}
	for _, scenario := range scenarios {
		t.Run(scenario, func(t *testing.T) {
			file := filepath.Join(dir, action.kind+"-intent-"+scenario+".json")
			args := append([]string{action.kind, action.verb, "--profile", profile, "--intent-file", file, "-o", "json"}, action.arguments...)
			notice := &teamNotice{want: "iori " + action.kind + " status --operation " + action.operation}
			var posts, reads atomic.Int32
			var statusPending atomic.Bool
			var handler http.HandlerFunc = func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.RequestURI() {
				case http.MethodPost + " " + action.path:
					posts.Add(1)
					var request map[string]string
					if err := json.NewDecoder(r.Body).Decode(&request); err != nil || !maps.Equal(request, action.request) {
						t.Error("unexpected Kaname mutation parameters")
					}
					marker := readTeamCLITestIntent(t, file)
					if marker.OperationID != "" || marker.Exit != 0 {
						t.Error("mutation reached Kaname after the intent was used")
					}
					switch scenario {
					case "unknown":
						_, _ = io.WriteString(w, `{"unverified":"`+teamCLIEmail+` `+teamCLIPrivate+`"}`)
					case "denied":
						w.WriteHeader(http.StatusForbidden)
						_, _ = io.WriteString(w, `{"message":"`+teamCLIEmail+` `+teamCLIPrivate+`"}`)
					default:
						_, _ = io.WriteString(w, action.pending)
					}
				case http.MethodGet + " /operations/" + action.operation:
					if !notice.seen.Load() {
						t.Error("operation poll started without a recovery notice")
					}
					attempt := reads.Add(1)
					if r.ContentLength != 0 {
						t.Error("operation read carried request parameters")
					}
					switch {
					case scenario == "resume" && attempt == 1:
						w.WriteHeader(http.StatusServiceUnavailable)
					case scenario == "deadline":
						_, _ = io.WriteString(w, strings.TrimSuffix(action.pending, `,"done":false}`)+fmt.Sprintf(`,"done":true,"error":{"code":%d,"message":%q}}`, codes.DeadlineExceeded, teamCLIPrivate))
					case scenario == "failed":
						_, _ = io.WriteString(w, action.failed)
					case statusPending.Load():
						_, _ = io.WriteString(w, action.pending)
					default:
						_, _ = io.WriteString(w, action.completed)
					}
				default:
					t.Error("team command reached an unexpected Kaname endpoint")
					w.WriteHeader(http.StatusBadRequest)
				}
			}
			hook.Store(&handler)
			defer hook.Store(nil)
			defer lostMembership.Store(false)
			for pass := range 2 {
				lostMembership.Store(pass > 0)
				var out, diag bytes.Buffer
				ctx := t.Context()
				if pass == 0 {
					ctx = context.WithValue(ctx, adminTunnelWorkspaceKey{}, dir)
				}
				notice.seen.Store(false)
				code := run(ctx, args, &out, io.MultiWriter(&diag, notice))
				if strings.Count(diag.String(), notice.want) > 1 {
					t.Fatal("duplicate operation recovery notice")
				}
				assertTeamCLIPrivate(t, out.String()+diag.String())
				intent := readTeamCLITestIntent(t, file)
				switch scenario {
				case "unknown":
					if code != 10 || out.Len() != 0 || !strings.Contains(diag.String(), "outcome is unknown") || intent.OperationID != "" || intent.Exit != 0 {
						t.Fatal("unknown submission was not kept as an uncertain intent")
					}
				case "denied":
					if code != 4 || out.Len() != 0 || strings.Contains(diag.String(), "unknown") || intent.OperationID != "" || intent.Exit != 4 {
						t.Fatal("confirmed request denial was not kept as a rejected intent")
					}
				case "failed", "deadline":
					wantCode := 6
					if action.kind == "member" {
						wantCode = 4
					}
					if scenario == "deadline" {
						wantCode = 9
					}
					if code != wantCode || strings.Contains(diag.String(), "outcome is unknown") || intent.OperationID != action.operation {
						t.Fatal("confirmed operation failure lost its exit code or recovery operation ID")
					}
					assertTeamCLIJSON(t, out.Bytes(), action, "failed")
				case "resume":
					if intent.OperationID != action.operation || intent.Exit != 0 || !strings.Contains(diag.String(), "iori "+action.kind+" status --operation "+action.operation) {
						t.Fatal("interrupted operation was not saved with its recovery command")
					}
					if pass == 0 {
						if code == 0 || out.Len() != 0 {
							t.Fatal("interrupted operation read produced a successful receipt")
						}
					} else {
						if code != 0 {
							t.Fatalf("could not resume the saved operation, exit %d", code)
						}
						assertTeamCLIJSON(t, out.Bytes(), action, "succeeded")
					}
				}
			}
			wantReads := int32(0)
			if scenario == "resume" {
				statusPending.Store(true)
				statusArgs := []string{action.kind, "status", "--profile", profile, "--operation", action.operation}
				var pending, completed, diag bytes.Buffer
				if code := run(t.Context(), append(statusArgs, "-o", "json"), &pending, &diag); code != 0 {
					t.Fatalf("pending status by operation ID exited %d", code)
				}
				assertTeamCLIJSON(t, pending.Bytes(), action, "pending")
				if action.kind == "account" && (strings.Contains(pending.String(), teamCLIAccount) || strings.Contains(pending.String(), teamCLIProject)) {
					t.Fatal("pending account status exposed uncommitted IDs")
				}
				statusPending.Store(false)
				if code := run(t.Context(), append(statusArgs, "-o", "table"), &completed, &diag); code != 0 {
					t.Fatalf("completed status by operation ID exited %d", code)
				}
				assertTeamCLIPrivate(t, pending.String()+completed.String()+diag.String())
				if diag.Len() != 0 || !strings.Contains(completed.String(), action.operation) || !strings.Contains(completed.String(), "succeeded") {
					t.Fatal("status table omitted the recovered operation")
				}
				for _, value := range action.result {
					if !strings.Contains(completed.String(), value) {
						t.Fatal("status table omitted a verified result field")
					}
				}
				wantReads = 4
			} else if scenario == "failed" || scenario == "deadline" {
				wantReads = 2
			}
			if posts.Load() != 1 || reads.Load() != wantReads {
				t.Fatalf("observed %d writes and %d operation reads", posts.Load(), reads.Load())
			}
		})
	}
}

func teamCLIOperation(id, description, metadata string) string {
	return fmt.Sprintf(`{"id":%q,"description":%q,"principalType":"user","principalId":%q,"createdBy":%q,"principalDisplayName":%q,"metadata":%s`,
		id, description, adminProjectUserID, adminProjectUserID, teamCLIPrivate, metadata)
}

func readTeamCLITestIntent(t *testing.T, path string) teamIntentRecord {
	t.Helper()
	var intent teamIntentRecord
	raw, err := os.ReadFile(path)
	info, statErr := os.Stat(path)
	if err != nil || statErr != nil || info.Mode() != 0600 || json.Unmarshal(raw, &intent) != nil || len(intent.Key) != 64 {
		t.Error("expected a private intent bound to the exact request")
	}
	assertTeamCLIPrivate(t, string(raw))
	return intent
}

func assertTeamCLIJSON(t *testing.T, raw []byte, action teamCLIAction, status string) {
	t.Helper()
	var receipt struct {
		Status      string            `json:"status"`
		OperationID string            `json:"operationId"`
		Result      map[string]string `json:"result"`
	}
	if json.Unmarshal(raw, &receipt) != nil || receipt.Status != status || receipt.OperationID != action.operation {
		t.Fatal("missing the exact operation receipt")
	}
	if status == "succeeded" && !maps.Equal(receipt.Result, action.result) || status != "succeeded" && receipt.Result != nil {
		t.Fatal("operation receipt did not project the verified result")
	}
}

func assertTeamCLIPrivate(t *testing.T, text string) {
	t.Helper()
	for _, private := range []string{teamCLIEmail, teamCLIPrivate, teamCLICandidate, adminProjectUserID} {
		if strings.Contains(text, private) {
			t.Error("team operation exposed recipient contact, actor, provisional user or raw Kaname data")
			return
		}
	}
}
