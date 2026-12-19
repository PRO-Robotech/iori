//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func TestProjectCreateScopeAndHelp(t *testing.T) {
	t.Setenv("IORI_PROFILE", "default")
	prefix := "project create --account " + adminProjectAccount + " --name site"
	selected, err := parseCommand(strings.Fields(prefix + " --profile other -o json --intent-file custom.intent.json"))
	if err != nil || selected.profile != "other" || selected.output != "json" || selected.parentID != adminProjectAccount || selected.resourceID != "site" || selected.intentFile != "custom.intent.json" {
		t.Fatal("project create lost the selected profile, output or intent")
	}
	for _, line := range []string{
		"project create --name site", "project create --account " + adminProjectAccount,
		prefix + " --intent-file=", prefix + " --name other", prefix + " --account " + adminProjectAccount,
		prefix + " --profile ../private", prefix + " --role admin", prefix + " --labels private", prefix + " -o wide",
	} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields(line), &out, &diag); code != 2 || out.Len() != 0 || diag.Len() == 0 || strings.Contains(diag.String(), "private") {
			t.Fatalf("unexpected project input result %d", code)
		}
	}
	for _, line := range []string{"project create --help", "help project create", "project --help"} {
		var out bytes.Buffer
		if run(t.Context(), strings.Fields(line), &out, io.Discard) != 0 || !strings.Contains(out.String(), "--intent-file") || strings.Contains(out.String(), "project grant") {
			t.Fatalf("wrong scope in %q", line)
		}
	}
	for _, suffix := range []string{" --profile other", " --intent-file ../outside"} {
		if code := runAttachedAdminCommand(t.Context(), strings.Fields(prefix+suffix), io.Discard, io.Discard); code != 2 {
			t.Fatal("attached project creation bypassed the session restrictions")
		}
	}
}

// This exercises the real CLI with the same HTTPS trust, primary browser
// identity and independent registration session used for catalog reads.
func testProjectCreationCLI(t *testing.T, profile, dir string, hook *atomic.Pointer[http.HandlerFunc], lostMembership *atomic.Bool) {
	t.Helper()
	testTeamCLI(t, profile, dir, hook, lostMembership)
	t.Run("team access", func(t *testing.T) { testTeamGrantCLI(t, profile, dir, hook) })
	t.Run("status-without-an-intent", func(t *testing.T) {
		testProjectStatusCLI(t, profile, hook, lostMembership)
	})
	for _, scenario := range []string{"success", "resume", "unknown", "denied", "duplicate", "default-file", "missing-account"} {
		t.Run(scenario, func(t *testing.T) {
			file := filepath.Join(dir, "create-"+scenario+".json")
			account := adminProjectAccount
			if scenario == "missing-account" {
				account = "acc00000000000000002"
			}
			args := []string{"project", "create", "--profile", profile, "--account", account, "--name", "site", "-o", "json"}
			if scenario != "default-file" {
				args = append(args, "--intent-file", file)
			}
			base := fmt.Sprintf(`{"id":%q,"description":"Create project site","principalType":"user","principalId":%q,"createdBy":%q,"metadata":{"@type":"type.googleapis.com/kaname.cloud.iam.v1.CreateProjectMetadata","accountId":%q,"projectId":%q}`,
				adminProjectOperation, adminProjectUserID, adminProjectUserID, adminProjectAccount, adminProjectFixtureID)
			result := base + fmt.Sprintf(`,"done":true,"response":{"@type":"type.googleapis.com/kaname.cloud.iam.v1.Project","id":%q,"name":"site","accountId":%q}}`, adminProjectFixtureID, adminProjectAccount)
			var submitted, polled atomic.Int32
			var hintSeen atomic.Bool
			var handler http.HandlerFunc = func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "POST" && r.URL.RequestURI() == "/iam/v1/projects" {
					if submitted.Add(1) != 1 {
						t.Error("replayed create")
					}
					if scenario != "default-file" {
						journal, err := readProjectCreateJournal(file)
						if err != nil || !journal.DispatchStarted || journal.OperationID != "" || journal.Binding.AccountID != adminProjectAccount {
							t.Error("request started before recording the intent")
						}
					}
					switch scenario {
					case "denied":
						w.WriteHeader(403)
					case "unknown":
						io.WriteString(w, `{"unverified":"private-response"}`)
					default:
						io.WriteString(w, base+`,"done":false}`)
					}
					return
				}
				if r.Method == "GET" && r.URL.RequestURI() == "/operations/"+adminProjectOperation {
					if !hintSeen.Load() {
						t.Error("project creation began polling before printing the operation status command")
					}
					attempt := polled.Add(1)
					if scenario == "resume" && attempt == 1 {
						w.WriteHeader(503)
					} else if scenario == "duplicate" {
						io.WriteString(w, base+`,"done":true,"error":{"code":6,"message":"private-response"}}`)
					} else {
						io.WriteString(w, result)
					}
					return
				}
				t.Error("request to unexpected Kaname endpoint")
				w.WriteHeader(400)
			}
			hook.Store(&handler)
			defer hook.Store(nil)
			defer lostMembership.Store(false)
			for pass := 0; pass < 2; pass++ {
				lostMembership.Store(pass == 1 && scenario == "resume")
				hintSeen.Store(false)
				var out bytes.Buffer
				diag := projectStatusHintRecorder{hint: "iori project status --operation " + adminProjectOperation + " --profile " + profile, seen: &hintSeen}
				code := run(t.Context(), args, &out, &diag)
				if strings.Contains(out.String()+diag.String(), "private-response") || strings.Contains(out.String(), "sensitive") {
					t.Fatal("exposed non-catalog data")
				}
				switch {
				case scenario == "unknown":
					if code != 10 || out.Len() != 0 || !strings.Contains(diag.String(), "unknown") || strings.Contains(diag.String(), "iori project status") {
						t.Fatal("lost reply was treated as success or as rejection")
					}
				case scenario == "denied":
					if code != 4 || out.Len() != 0 || strings.Contains(diag.String(), "unknown") ||
						!strings.Contains(diag.String(), "account owner") || !strings.Contains(diag.String(), "iori get projects --account "+adminProjectAccount) {
						t.Fatal("lost a confirmed synchronous denial")
					}
				case scenario == "duplicate":
					if code != 6 || out.Len() != 0 || !strings.Contains(diag.String(), "already in use") {
						t.Fatal("name collision treated as creation")
					}
				case scenario == "missing-account":
					if code != 5 || out.Len() != 0 {
						t.Fatal("account outside the catalog was used")
					}
					if _, err := os.Stat(file); !os.IsNotExist(err) {
						t.Fatal("ineligible account consumed an intent")
					}
				case scenario == "resume" && pass == 0:
					if code == 0 || out.Len() != 0 || !strings.Contains(diag.String(), adminProjectOperation) {
						t.Fatal("interrupted read was treated as success")
					}
				default:
					var ticket ioriclient.KanameProjectCreateTicket
					if code != 0 || json.Unmarshal(out.Bytes(), &ticket) != nil || ticket.Status != ioriclient.KanameProjectCreateSucceeded ||
						ticket.ProjectID != adminProjectFixtureID || ticket.OperationID != adminProjectOperation || ticket.Result == nil || ticket.Result.AccountID != adminProjectAccount || ticket.Result.Name != "site" {
						t.Fatalf("missing exact receipt, code %d, diagnostics %s", code, &diag)
					}
				}
			}
			wantPosts, wantGets := int32(1), int32(2)
			if scenario == "denied" || scenario == "unknown" {
				wantGets = 0
			}
			if scenario == "missing-account" {
				wantPosts, wantGets = 0, 0
			}
			if submitted.Load() != wantPosts || polled.Load() != wantGets {
				t.Fatalf("observed %d writes, %d polls", submitted.Load(), polled.Load())
			}
		})
	}
}
