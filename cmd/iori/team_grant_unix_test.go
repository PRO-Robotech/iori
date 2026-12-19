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
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const teamBinding = "acb00000000000000012"

func TestTeamGrantAcceptsOneExplicitReader(t *testing.T) {
	t.Setenv("IORI_PROFILE", "default")
	create := "grant create --account " + adminProjectAccount + " --project " + adminProjectFixtureID + " --role iam.project.view --user " + teamCLIConfirmedUser
	revoke := "grant revoke grant/" + teamBinding + " --project " + adminProjectFixtureID + " --confirm " + teamBinding
	for _, line := range []string{create, revoke, strings.Replace(revoke, "grant/", "", 1)} {
		if cmd, err := parseCommand(strings.Fields(line)); err != nil || cmd.output != "table" || cmd.parentID != adminProjectFixtureID {
			t.Fatalf("lost project %v", err)
		}
	}
	for _, line := range []string{create + " --user " + teamCLICandidate, create + " --all", create + " --project " + adminProjectFixtureID,
		strings.Replace(create, "iam.project.view", "iori.operator", 1), strings.Replace(create, "usr", "sva", 1),
		strings.Replace(create, "--account "+adminProjectAccount, "", 1), strings.Replace(revoke, "--confirm "+teamBinding, "", 1),
		strings.Replace(revoke, "grant/"+teamBinding, "acb00000000000000013", 1), revoke + " --user " + teamCLIConfirmedUser} {
		if code := run(t.Context(), strings.Fields(line), io.Discard, io.Discard); code != 2 {
			t.Errorf("accepted broad grant, exit %d", code)
		}
	}
}

// Run through the real primary and registration credentials. Only Kaname is
// simulated. A later revocation must remain visible on replay of the first intent.
func testTeamGrantCLI(t *testing.T, profile, dir string, hook *atomic.Pointer[http.HandlerFunc]) {
	t.Helper()
	const createOp = "iop00000000000000017"
	const revokeOp = "iop00000000000000018"
	const bindingPath = "/iam/v1/accessBindings/" + teamBinding
	const prefix = "type.googleapis.com/kaname.cloud.iam.v1."
	var creates, revokes, lookups, bindingReads atomic.Int32
	var revoked atomic.Bool
	binding := func(nowRevoked bool) string {
		status := `"status":"ACTIVE"`
		if nowRevoked {
			status = `"status":"REVOKED","revokedByUserId":"` + adminProjectUserID + `","revocationReason":"REVOCATION_REASON_REVOKE","revokedAt":"2026-01-02T00:00:00Z"`
		}
		return fmt.Sprintf(`{"id":%q,"scopeType":"iam.project","scopeId":%q,"roleId":%q,"grantedByUserId":%q,"subjects":[{"type":"SUBJECT_TYPE_USER","id":%q}],"target":{"resources":{"resources":[{"type":"iam.project","id":%q}]}},%s}`,
			teamBinding, adminProjectFixtureID, ioriclient.ProjectGrantViewerRole, adminProjectUserID, teamCLIConfirmedUser, adminProjectFixtureID, status)
	}
	operation := func(revoke, done bool) string {
		op, action := createOp, "Create"
		if revoke {
			op, action = revokeOp, "Revoke"
		}
		base := teamCLIOperation(op, "private", fmt.Sprintf(`{"@type":%q,"accessBindingId":%q}`, prefix+action+"AccessBindingMetadata", teamBinding))
		if !done {
			return base + `,"done":false}`
		}
		return base + `,"done":true,"response":{"@type":"` + prefix + `AccessBinding",` + strings.TrimPrefix(binding(revoke), "{") + "}"
	}
	notice := &teamNotice{want: "iori get grant/" + teamBinding}
	var handler http.HandlerFunc = func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/operations/") && !notice.seen.Load() {
			t.Error("grant poll started without the binding ID")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /iam/v1/projects":
			fmt.Fprintf(w, `{"projects":[{"id":%q,"accountId":%q,"name":"demo"}]}`, adminProjectFixtureID, adminProjectAccount)
		case "GET /iam/v1/accounts/" + adminProjectAccount + "/memberships":
			lookups.Add(1)
			if r.URL.RawQuery != "filter=userId%3D%22"+teamCLIConfirmedUser+"%22&pageSize=2" {
				t.Error("unscoped membership lookup")
			}
			fmt.Fprintf(w, `{"memberships":[{"id":%q,"userId":%q,"accountId":%q,"state":"ACTIVE"}]}`, teamCLIMembership, teamCLIConfirmedUser, adminProjectAccount)
		case "POST /iam/v1/accessBindings":
			creates.Add(1)
			io.WriteString(w, operation(false, false))
		case "GET /operations/" + createOp:
			io.WriteString(w, operation(false, true))
		case "GET " + bindingPath:
			if bindingReads.Add(1) == 1 {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			io.WriteString(w, binding(revoked.Load()))
		case "POST " + bindingPath + ":revoke":
			revokes.Add(1)
			revoked.Store(true)
			io.WriteString(w, operation(true, false))
		case "GET /operations/" + revokeOp:
			io.WriteString(w, operation(true, true))
		default:
			t.Error("unexpected team access request")
			w.WriteHeader(400)
		}
	}
	hook.Store(&handler)
	defer hook.Store(nil)
	create := []string{"grant", "create", "--account", adminProjectAccount, "--project", adminProjectFixtureID, "--user", teamCLIConfirmedUser, "--role", "iam.project.view", "--intent-file", filepath.Join(dir, "team-view.json")}
	revoke := []string{"grant", "revoke", teamBinding, "--project", adminProjectFixtureID, "--confirm", teamBinding, "--intent-file", filepath.Join(dir, "team-revoke.json")}
	for i, tc := range []struct {
		args       []string
		op, status string
		code       int
	}{
		{create, createOp, "ACTIVE", 0}, {create, createOp, "ACTIVE", 0}, {revoke, revokeOp, "REVOKED", 0}, {revoke, revokeOp, "REVOKED", 0}, {create, createOp, "REVOKED", 6},
	} {
		var out, diag bytes.Buffer
		ctx := t.Context()
		if i%2 == 0 {
			ctx = context.WithValue(ctx, adminTunnelWorkspaceKey{}, dir)
		}
		notice.seen.Store(false)
		code := run(ctx, append(tc.args, "--profile", profile, "-o", "json"), &out, io.MultiWriter(&diag, notice))
		var reply struct {
			OperationID string                               `json:"operationId"`
			Grant       ioriclient.KanameProjectGrantDetails `json:"grant"`
		}
		if code != tc.code || json.Unmarshal(out.Bytes(), &reply) != nil || reply.OperationID != tc.op || reply.Grant.Status != tc.status ||
			reply.Grant.SubjectID != teamCLIConfirmedUser || reply.Grant.BindingID != teamBinding || strings.Count(diag.String(), notice.want) != 1 {
			t.Fatalf("step %d failed with exit %d, %s", i, code, &diag)
		}
	}
	if lookups.Load() != 1 || creates.Load() != 1 || revokes.Load() != 1 {
		t.Fatalf("expected one lookup, grant and revocation, got %d %d %d", lookups.Load(), creates.Load(), revokes.Load())
	}
}

func TestTeamObserverGrantRequiresOneApplicationEnvironmentPair(t *testing.T) {
	t.Setenv("IORI_PROFILE", "default")
	const app = "iap-0123456789abcdefg"
	const env = "ien-0123456789abcdefg"
	prefix := "grant create --account " + adminProjectAccount + " --project " + adminProjectFixtureID + " --user " + teamCLIConfirmedUser
	create := prefix + " --role iori.observer"
	pair := " --app " + app + " --env " + env
	cmd, err := parseCommand(strings.Fields(create + pair))
	if err != nil || cmd.teamObserver.ApplicationID != app || cmd.teamObserver.EnvironmentID != env {
		t.Fatalf("observer grant lost exact targets: %+v, %v", cmd.teamObserver, err)
	}
	for _, line := range []string{
		create, create + " --app " + app, create + " --env " + env,
		create + pair + " --app " + app, create + pair + " --env " + env,
		create + " --app " + env + " --env " + app,
		prefix + " --role iam.project.view" + pair,
		prefix + " --role iori.operator" + pair,
		"grant revoke " + teamBinding + " --project " + adminProjectFixtureID + " --confirm " + teamBinding + pair,
	} {
		if code := run(t.Context(), strings.Fields(line), io.Discard, io.Discard); code != 2 {
			t.Errorf("accepted out-of-scope observer grant arguments %q, exit %d", line, code)
		}
	}
}

func testTeamObserverGrantCLI(t *testing.T, dir, primaryToken, nativeToken string, iori, kaname *atomic.Pointer[http.HandlerFunc]) {
	t.Helper()
	const (
		app         = "iap-0123456789abcdefg"
		env         = "ien-0123456789abcdefg"
		createOp    = "iop00000000000000027"
		revokeOp    = "iop00000000000000028"
		bindingPath = "/iam/v1/accessBindings/" + teamBinding
		prefix      = "type.googleapis.com/kaname.cloud.iam.v1."
	)
	var catalogReads, membershipReads, creates, revokes atomic.Int32
	var revoked atomic.Bool
	checkBearer := func(w http.ResponseWriter, r *http.Request, token string) bool {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("grant command used a credential from the wrong audience")
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		w.Header().Set("Content-Type", "application/json")
		return true
	}
	binding := func(revoked bool) string {
		status := `"status":"ACTIVE"`
		if revoked {
			status = fmt.Sprintf(`"status":"REVOKED","revokedByUserId":%q,"revocationReason":"REVOCATION_REASON_REVOKE","revokedAt":"2026-01-02T00:00:00Z"`, adminProjectUserID)
		}
		return fmt.Sprintf(`{"id":%q,"scopeType":"iam.project","scopeId":%q,"roleId":%q,"grantedByUserId":%q,"subjects":[{"type":"SUBJECT_TYPE_USER","id":%q}],"target":{"resources":{"resources":[{"type":"iori.application","id":%q},{"type":"iori.environment","id":%q}]}},%s}`,
			teamBinding, getTestProject, ioriclient.ProjectGrantObserverRole, adminProjectUserID, teamCLIConfirmedUser, app, env, status)
	}
	reply := func(op, action string, done bool) string {
		basic := teamCLIOperation(op, "private", fmt.Sprintf(`{"@type":%q,"accessBindingId":%q}`, prefix+action+"AccessBindingMetadata", teamBinding))
		if !done {
			return basic + `,"done":false}`
		}
		return basic + `,"done":true,"response":{"@type":"` + prefix + `AccessBinding",` + strings.TrimPrefix(binding(action == "Revoke"), "{") + "}"
	}
	var ioriHandler http.HandlerFunc = func(w http.ResponseWriter, r *http.Request) {
		if !checkBearer(w, r, primaryToken) {
			return
		}
		catalogReads.Add(1)
		switch r.Method + " " + r.URL.RequestURI() {
		case "GET /iori/v1/applications/" + app:
			fmt.Fprintf(w, `{"id":%q,"accountId":%q,"projectId":%q,"name":"demo","registration":"confirmed","createdAt":"2026-01-01T00:00:00Z"}`, app, adminProjectAccount, getTestProject)
		case "GET /iori/v1/environments/" + env:
			fmt.Fprintf(w, `{"environment":{"id":%q,"accountId":%q,"projectId":%q,"applicationId":%q,"name":"demo","registration":"confirmed","createdAt":"2026-01-01T00:00:00Z"},"specState":"restricted"}`,
				env, adminProjectAccount, getTestProject, app)
		default:
			t.Error("unexpected observer Iori request")
			w.WriteHeader(http.StatusNotFound)
		}
	}
	var kanameHandler http.HandlerFunc = func(w http.ResponseWriter, r *http.Request) {
		if !checkBearer(w, r, nativeToken) {
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /iam/v1/me":
			fmt.Fprintf(w, `{"userId":%q,"subject":%q}`, adminProjectUserID, "user:"+adminProjectUserID)
		case "GET /iam/v1/projects":
			fmt.Fprintf(w, `{"projects":[{"id":%q,"accountId":%q,"name":"demo"}]}`, getTestProject, adminProjectAccount)
		case "GET /iam/v1/accounts/" + adminProjectAccount + "/memberships":
			membershipReads.Add(1)
			fmt.Fprintf(w, `{"memberships":[{"id":%q,"userId":%q,"accountId":%q,"state":"ACTIVE"}]}`, teamCLIMembership, teamCLIConfirmedUser, adminProjectAccount)
		case "POST /iam/v1/accessBindings":
			creates.Add(1)
			if catalogReads.Load() != 2 || membershipReads.Load() != 1 {
				t.Error("observer write started before all preflight reads")
			}
			_, _ = io.WriteString(w, reply(createOp, "Create", false))
		case "GET /operations/" + createOp:
			_, _ = io.WriteString(w, reply(createOp, "Create", true))
		case "GET " + bindingPath:
			_, _ = io.WriteString(w, binding(revoked.Load()))
		case "POST " + bindingPath + ":revoke":
			revokes.Add(1)
			revoked.Store(true)
			_, _ = io.WriteString(w, reply(revokeOp, "Revoke", false))
		case "GET /operations/" + revokeOp:
			_, _ = io.WriteString(w, reply(revokeOp, "Revoke", true))
		default:
			t.Error("unexpected observer Kaname request")
			w.WriteHeader(http.StatusNotFound)
		}
	}
	iori.Store(&ioriHandler)
	kaname.Store(&kanameHandler)
	defer iori.Store(nil)
	defer kaname.Store(nil)

	create := []string{"grant", "create", "--account", adminProjectAccount, "--project", getTestProject, "--user", teamCLIConfirmedUser,
		"--role", "iori.observer", "--intent-file", filepath.Join(dir, "observer-create.json"), "-o", "json", "--app", app, "--env", env}
	revoke := []string{"grant", "revoke", teamBinding, "--project", getTestProject, "--confirm", teamBinding, "--intent-file", filepath.Join(dir, "observer-revoke.json"), "-o", "json"}
	changedApp, changedEnv := append([]string(nil), create...), append([]string(nil), create...)
	changedApp[len(changedApp)-3] = "iap-00000000000000000"
	changedEnv[len(changedEnv)-1] = "ien-00000000000000000"
	changedRole := append([]string(nil), create[:len(create)-4]...)
	changedRole[9] = "iam.project.view"
	for _, tc := range []struct {
		args       []string
		op, status string
		code       int
	}{
		{create, createOp, "ACTIVE", 0}, {create, createOp, "ACTIVE", 0},
		{changedApp, "", "", 1}, {changedEnv, "", "", 1}, {changedRole, "", "", 1},
		{revoke, revokeOp, "REVOKED", 0}, {revoke, revokeOp, "REVOKED", 0}, {create, createOp, "REVOKED", 6},
	} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), tc.args, &out, &diag); code != tc.code {
			t.Fatalf("unexpected observer CLI exit %d, want %d: %s", code, tc.code, &diag)
		}
		if tc.op == "" {
			if out.Len() != 0 || !strings.Contains(diag.String(), errTeamIntent.Error()) {
				t.Fatalf("observer accepted changed intent: %s", &diag)
			}
			continue
		}
		var receipt struct {
			OperationID string                               `json:"operationId"`
			Grant       ioriclient.KanameProjectGrantDetails `json:"grant"`
		}
		wantApp := ioriclient.KanameProjectGrantTarget{Type: "iori.application", ID: app}
		wantEnv := ioriclient.KanameProjectGrantTarget{Type: "iori.environment", ID: env}
		grant := &receipt.Grant
		if json.Unmarshal(out.Bytes(), &receipt) != nil || receipt.OperationID != tc.op ||
			grant.RoleID != ioriclient.ProjectGrantObserverRole || grant.Status != tc.status || grant.SubjectID != teamCLIConfirmedUser ||
			len(grant.Targets) != 2 || grant.Targets[0] != wantApp || grant.Targets[1] != wantEnv {
			t.Fatalf("incorrect observer receipt: %s, %s", &out, &diag)
		}
	}
	if catalogReads.Load() != 2 || membershipReads.Load() != 1 || creates.Load() != 1 || revokes.Load() != 1 {
		t.Fatal("observer replay performed another preflight, create, or revoke")
	}

	for _, tc := range []struct {
		name, path, token, hint string
		server                  *atomic.Pointer[http.HandlerFunc]
	}{
		{"application", "/iori/v1/applications/" + app, primaryToken, "iori auth login --profile default", iori},
		{"environment", "/iori/v1/environments/" + env, primaryToken, "iori auth login --profile default", iori},
		{"membership", "/iam/v1/accounts/" + adminProjectAccount + "/memberships", nativeToken, "iori auth login --registration --profile default", kaname},
	} {
		t.Run(tc.name+" authentication", func(t *testing.T) {
			previous := tc.server.Load()
			var rejected atomic.Int32
			var reject http.HandlerFunc = func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != tc.path {
					(*previous)(w, r)
					return
				}
				if !checkBearer(w, r, tc.token) {
					return
				}
				rejected.Add(1)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"code":16,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"AUTHN_REQUIRED","domain":"iori.kacho.cloud"}]}`)
			}
			tc.server.Store(&reject)
			defer tc.server.Store(previous)
			args := append([]string(nil), create...)
			args[11] = filepath.Join(dir, "observer-unauthorized-"+tc.name+".json")
			var out, diag bytes.Buffer
			code := run(t.Context(), args, &out, &diag)
			if code != 3 || out.Len() != 0 || rejected.Load() != 1 || creates.Load() != 1 ||
				!strings.Contains(diag.String(), tc.hint) || strings.Count(diag.String(), "iori auth login") != 1 {
				t.Fatalf("unexpected observer authentication exit %d with %d rejections: %s", code, rejected.Load(), &diag)
			}
		})
	}
}
