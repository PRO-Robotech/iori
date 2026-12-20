//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestScopedNamesThroughAttachedAdmin(t *testing.T) {
	f := newFirstApplyFixture(t)
	const name = "staging"
	const badProject = "prj00000000000000009"
	const missingID = "ien-00000000000000009"
	const envList = "/iori/v1/environments"
	const appList = "/iori/v1/applications"
	const envPath = envList + "/" + reservationEnv
	const otherPath = envList + "/" + copySourceEnv
	const forbidden = `{"code":7,"message":"private-object","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"FORBIDDEN_ACTION"}]}`
	const notFound = `{"code":5,"message":"private-object","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"TARGET_NOT_FOUND"}]}`
	app := func(id, label string) string {
		return fmt.Sprintf(`{"id":%q,"accountId":%q,"projectId":%q,"name":%q,"registration":"confirmed","createdAt":%q}`,
			id, adminProjectAccount, adminProjectFixtureID, label, firstApplyTestTime)
	}
	environment := func(id, parent, project, label, state string) string {
		return fmt.Sprintf(`{"id":%q,"accountId":%q,"projectId":%q,"applicationId":%q,"name":%q,"registration":%q,"createdAt":%q}`,
			id, adminProjectAccount, project, parent, label, state, firstApplyTestTime)
	}
	var mode string
	profile, signIn := configureFirstDeploymentAdmin(t, f, func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodGet || r.Header.Get("Idempotency-Key") != "" || r.Header.Get("X-Iori-Vault-Authorization") != "" {
			t.Error("a named read tried to change a resource or use a privileged credential")
			w.WriteHeader(http.StatusBadRequest)
			return true
		}
		q := r.URL.Query()
		switch r.URL.Path {
		case appList:
			f.count["appLookup"]++
			if q.Get("projectId") != adminProjectFixtureID {
				t.Error("application name resolution escaped its project")
			}
			switch q.Get("filter") {
			case `name="api"`:
				if q.Get("pageToken") == "" {
					fmt.Fprint(w, `{"applications":[],"nextPageToken":"next-application-page"}`)
				} else {
					if q.Get("pageToken") != "next-application-page" {
						t.Error("application lookup changed the cursor")
					}
					fmt.Fprintf(w, `{"applications":[%s]}`, app(reservationApp, "api"))
				}
			case `name="other"`:
				fmt.Fprintf(w, `{"applications":[%s]}`, app(copySourceApp, "other"))
			default:
				t.Error("application lookup did not use an exact name")
				w.WriteHeader(http.StatusBadRequest)
			}
		case envList:
			f.count["envLookup"]++
			parent := q.Get("applicationId")
			id := reservationEnv
			if parent == copySourceApp {
				id = copySourceEnv
			} else if parent != reservationApp {
				t.Error("environment name resolution escaped the selected application")
			}
			if q.Get("filter") == "" {
				fmt.Fprintf(w, `{"environments":[%s]}`, environment(id, parent, adminProjectFixtureID, name, "confirmed"))
				return true
			}
			if q.Get("filter") != `name="staging"` {
				t.Error("environment lookup tried a non-exact name or reinterpreted an ID")
			}
			switch mode {
			case "hidden":
				fmt.Fprint(w, `{"environments":[]}`)
			case "denied":
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, forbidden)
			case "pending":
				fmt.Fprintf(w, `{"environments":[%s]}`, environment(id, parent, adminProjectFixtureID, name, "pending"))
			case "foreign":
				fmt.Fprintf(w, `{"environments":[%s]}`, environment(id, parent, badProject, name, "confirmed"))
			case "different-name":
				fmt.Fprintf(w, `{"environments":[%s]}`, environment(id, parent, adminProjectFixtureID, "private-object", "confirmed"))
			case "cycle":
				fmt.Fprint(w, `{"environments":[],"nextPageToken":"next-environment-page"}`)
			case "duplicate":
				if q.Get("pageToken") == "" {
					fmt.Fprintf(w, `{"environments":[%s],"nextPageToken":"next-environment-page"}`, environment(id, parent, adminProjectFixtureID, name, "confirmed"))
				} else {
					fmt.Fprintf(w, `{"environments":[%s]}`, environment(missingID, parent, adminProjectFixtureID, name, "confirmed"))
				}
			default:
				fmt.Fprintf(w, `{"environments":[%s]}`, environment(id, parent, adminProjectFixtureID, name, "confirmed"))
			}
		case envPath, otherPath:
			f.count["get"]++
			id, parent := reservationEnv, reservationApp
			if r.URL.Path == otherPath {
				id, parent = copySourceEnv, copySourceApp
			}
			label := name
			if mode == "replaced-view" {
				label = "private-object"
			}
			fmt.Fprintf(w, `{"environment":%s,"specState":"absent","writePrecondition":"protected-precondition"}`,
				environment(id, parent, adminProjectFixtureID, label, "confirmed"))
		case envList + "/" + missingID:
			f.count["missingID"]++
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, notFound)
		case envPath + "/applicationLogs":
			f.count["logs"]++
			fmt.Fprintf(w, `{"start":%s,"end":%s,"limit":%s,"events":[]}`, q.Get("start"), q.Get("end"), q.Get("limit"))
		case envPath + "/metrics":
			f.count["top"]++
			fmt.Fprintf(w, `{"metric":%q,"start":%s,"end":%s,"step":%s,"samples":[]}`, q.Get("metric"), q.Get("start"), q.Get("end"), q.Get("step"))
		case envPath + "/auditEvents":
			f.count["events"]++
			fmt.Fprint(w, `{"auditEvents":[]}`)
		default:
			t.Errorf("unexpected scoped read %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
		return true
	})
	root := protectedFixtureDir(t)
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, root)
	var out, diag bytes.Buffer
	check := func(output, diagnostic string) {
		t.Helper()
		if (output == "" && out.Len() != 0) || !strings.Contains(out.String(), output) || !strings.Contains(diag.String(), diagnostic) ||
			strings.Contains(out.String()+diag.String(), "private-object") {
			t.Fatalf("wanted %q / %q, got %q / %q", output, diagnostic, &out, &diag)
		}
		out.Reset()
		diag.Reset()
	}
	type step struct{ command, output, diagnostic, state string }
	steps := []step{
		{"context use --app app/api", "", "Select a project", ""},
		{"get env/staging", "", "Select a project", ""},
		{"get env/" + reservationEnv + " -o name", "env/" + reservationEnv, "", ""},
		{"context use --project project/" + adminProjectFixtureID, adminProjectFixtureID, "", ""},
		{"get env/staging", "", "select an application", ""},
		{"context use --app app/api -o name", "app/" + reservationApp, "", ""},
		{"get envs -o name", "env/" + reservationEnv, "", ""},
		{"get env/staging -o name", "env/" + reservationEnv, "", ""},
		{"describe env staging", reservationEnv, "", ""},
		{"logs env/staging -o json", `"events":[]`, "", ""},
		{"top env/staging -o json", reservationEnv, "", ""},
		{"get events --for env/staging -o json", `"auditEvents":[]`, "", ""},
		{"get env/staging", "", errNamedMissing.Error(), "hidden"},
		{"get env/staging", "", errNamedMissing.Error(), "denied"},
		{"get env/staging", "", errNamedMissing.Error(), "pending"},
		{"logs env/staging", "", errNamedScope.Error(), "foreign"},
		{"get events --for env/staging", "", "invalid Iori environment list", "different-name"},
		{"get env/staging", "", errNamedMultiple.Error(), "duplicate"},
		{"get env/staging", "", "did not return a complete exact-name catalog", "cycle"},
		{"get env/staging", "", errNamedScope.Error(), "replaced-view"},
		{"get env/ien-short", "", "expected an environment ID or an exact name", ""},
		{"get env/" + missingID, "", "TARGET_NOT_FOUND", ""},
		{"context use --app app/other -o name", "app/" + copySourceApp, "", ""},
		{"get env/staging -o name", "env/" + copySourceEnv, "", ""},
		{"get env/" + reservationEnv + " -o name", "env/" + reservationEnv, "", ""},
		{"context use --project project/" + adminProjectFixtureID, adminProjectFixtureID, "", ""},
		{"get env/staging", "", "select an application", ""},
		{"context use --app app/api -o name", "app/" + reservationApp, "", ""},
		{"context use --account account/" + adminProjectAccount, adminProjectAccount, "", ""},
		{"get env/staging", "", "Select a project", ""},
		{"context use --project project/" + adminProjectFixtureID + " --app app/api -o name", "app/" + reservationApp, "", ""},
	}
	script := firstApplyScript{}
	for i, next := range steps {
		script.steps = append(script.steps, func() string {
			if i == 0 {
				signIn()
			} else {
				prev := steps[i-1]
				check(prev.output, prev.diagnostic)
			}
			f.mu.Lock()
			mode = next.state
			f.mu.Unlock()
			return next.command + "\n"
		})
	}
	script.steps = append(script.steps, func() string {
		last := steps[len(steps)-1]
		check(last.output, last.diagnostic)
		return "exit\n"
	})
	if code := adminSession(ctx, root, profile, &script, &out, &diag); code != 0 {
		t.Fatalf("named reads returned %d", code)
	}
	if f.count["logs"] != 1 || f.count["top"] != 2 || f.count["events"] != 1 || f.count["missingID"] != 1 || f.count["get"] != 6 {
		t.Fatal("an unresolved name reached a resource or an exact ID was rerouted")
	}
	reconnect := firstApplyScript{steps: []func() string{func() string {
		signIn()
		return "get env/staging\nexit\n"
	}}}
	if code := adminSession(ctx, root, profile, &reconnect, &out, &diag); code != 2 {
		t.Fatalf("a new console reused the previous application's context, exit %d", code)
	}
	check("", "Select a project")
}
