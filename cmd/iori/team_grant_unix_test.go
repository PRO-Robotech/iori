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
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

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
	if err != nil || cmd.teamGrantTarget.ApplicationID != app || cmd.teamGrantTarget.EnvironmentID != env {
		t.Fatalf("observer grant lost exact targets: %+v, %v", cmd.teamGrantTarget, err)
	}
	for _, line := range []string{
		create, create + " --app " + app, create + " --env " + env,
		create + pair + " --app " + app, create + pair + " --env " + env,
		create + " --app " + env + " --env " + app,
		prefix + " --role iam.project.view" + pair,
		"grant revoke " + teamBinding + " --project " + adminProjectFixtureID + " --confirm " + teamBinding + pair,
	} {
		if code := run(t.Context(), strings.Fields(line), io.Discard, io.Discard); code != 2 {
			t.Errorf("accepted out-of-scope observer grant arguments %q, exit %d", line, code)
		}
	}
}

func TestTeamOperatorGrantRequiresExactTargetAndRevocationConfirmation(t *testing.T) {
	t.Setenv("IORI_PROFILE", "default")
	const app = "iap-0123456789abcdefg"
	const env = "ien-0123456789abcdefg"
	create := "grant create --account " + adminProjectAccount + " --project " + adminProjectFixtureID + " --user " + teamCLIConfirmedUser + " --role iori.operator"
	revoke := "grant revoke " + teamBinding + " --project " + adminProjectFixtureID + " --confirm " + teamBinding
	account := " --account " + adminProjectAccount
	pair := " --app " + app + " --env " + env
	for _, line := range []string{create + pair, revoke + account + pair} {
		cmd, err := parseCommand(strings.Fields(line))
		if err != nil || cmd.teamGrantRole != ioriclient.ProjectGrantOperatorRole {
			t.Fatalf("operator grant lost its command parameters: %v", err)
		}
	}
	for _, line := range []string{create + " --app " + app, create + " --env " + env,
		create + " --app " + app + " --env " + env + " --env " + env,
		revoke + account, revoke + pair, revoke + account + " --env " + env, revoke + account + pair + " --env " + env,
		strings.Replace(revoke+account+pair, "--confirm "+teamBinding, "--confirm acb00000000000000013", 1)} {
		if _, err := parseCommand(strings.Fields(line)); err == nil {
			t.Fatalf("accepted incomplete or repeated operator arguments: %s", line)
		}
	}
}

func TestTeamDatabaseMigratorGrantRequiresExactSource(t *testing.T) {
	t.Setenv("IORI_PROFILE", "default")
	scope := " --account " + adminProjectAccount + " --project " + getTestProject + " --app " + getTestApp + " --env " + dbCatalogEnv
	db := " --database database/" + dbCatalogSource
	create := "grant create --role iori.database_migrator --user member/" + teamCLIConfirmedUser + scope
	revoke := "grant revoke grant/" + teamBinding + " --confirm grant/" + teamBinding + scope
	for _, line := range []string{create + db, revoke + db} {
		cmd, err := parseCommand(strings.Fields(line))
		if err != nil || cmd.teamDatabaseSource != dbCatalogSource || cmd.teamGrantRole != ioriclient.ProjectGrantDatabaseMigratorRole {
			t.Fatalf("exact database grant arguments were rejected: %v", err)
		}
	}
	for _, line := range []string{create, create + " --database notes-db", create + " --database " + dbCatalogSource,
		create + db + db, revoke + db + db, strings.ReplaceAll(create+db, "iori.database_migrator", "iori.workload_use"),
		strings.ReplaceAll(create+db, "iori.database_migrator", "iori.operator"),
		strings.Replace(revoke+db, " --env "+dbCatalogEnv, "", 1),
		strings.Replace(revoke+db, " --confirm grant/"+teamBinding, "", 1),
		strings.Replace(create+db, "member/"+teamCLIConfirmedUser, "sva00000000000000002", 1)} {
		if _, err := parseCommand(strings.Fields(line)); err == nil {
			t.Fatalf("invalid database grant arguments were accepted: %s", line)
		}
	}
	for _, command := range []string{"grant create --help", "grant revoke --help"} {
		var out bytes.Buffer
		if run(t.Context(), strings.Fields(command), &out, io.Discard) != 0 ||
			!strings.Contains(out.String(), "iori.database_migrator") || !strings.Contains(out.String(), "--database database/SOURCE_ID") {
			t.Fatalf("database grant arguments absent from help: %s", &out)
		}
	}
}

func testTeamObserverGrantCLI(t *testing.T, dir, primaryToken, nativeToken string, iori, kaname *atomic.Pointer[http.HandlerFunc]) {
	t.Helper()
	for _, role := range []string{ioriclient.ProjectGrantObserverRole, ioriclient.ProjectGrantOperatorRole, ioriclient.ProjectGrantDatabaseMigratorRole} {
		t.Run(grantRoleName(role), func(t *testing.T) {
			testTeamEnvironmentGrantCLI(t, dir, primaryToken, nativeToken, iori, kaname, role)
		})
	}
}

func testTeamEnvironmentGrantCLI(t *testing.T, dir, primaryToken, nativeToken string, iori, kaname *atomic.Pointer[http.HandlerFunc], role string) {
	t.Helper()
	const (
		app         = "iap-0123456789abcdefg"
		env         = "ien-0123456789abcdefg"
		createOp    = "iop00000000000000027"
		revokeOp    = "iop00000000000000028"
		bindingPath = "/iam/v1/accessBindings/" + teamBinding
		prefix      = "type.googleapis.com/kaname.cloud.iam.v1."
	)
	operator := role == ioriclient.ProjectGrantOperatorRole
	migrator := role == ioriclient.ProjectGrantDatabaseMigratorRole
	scopedRevoke := operator || migrator
	roleName := grantRoleName(role)
	wantTargets := []ioriclient.KanameProjectGrantTarget{{Type: "iori.environment", ID: env}}
	var labels string
	if migrator {
		wantTargets = []ioriclient.KanameProjectGrantTarget{{Type: "iori.database", ID: dbCatalogSource}}
	} else if operator {
		labels = `,"labels":{"private":"private-label-content"}`
	} else {
		wantTargets = append([]ioriclient.KanameProjectGrantTarget{{Type: "iori.application", ID: app}}, wantTargets...)
	}
	targets, err := json.Marshal(wantTargets)
	if err != nil {
		t.Fatal(err)
	}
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
		return fmt.Sprintf(`{"id":%q,"scopeType":"iam.project","scopeId":%q,"roleId":%q,"grantedByUserId":%q,"subjects":[{"type":"SUBJECT_TYPE_USER","id":%q}],"target":{"resources":{"resources":%s}},%s%s}`,
			teamBinding, getTestProject, role, adminProjectUserID, teamCLIConfirmedUser, targets, status, labels)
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
			if migrator {
				view := databaseOrderCatalogFixture()
				view.Environment.AccountId = adminProjectAccount
				view.Environment.ProjectId = getTestProject
				view.Environment.ApplicationId = app
				view.Current.Spec.Components = nil
				raw, err := protojson.Marshal(view)
				if err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				_, _ = w.Write(raw)
				return
			}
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
			if migrator {
				want := &iamv1.CreateAccessBindingRequest{
					ScopeType: "iam.project", ScopeId: getTestProject, RoleId: ioriclient.ProjectGrantDatabaseMigratorRole,
					Subjects: []*iamv1.Subject{{Type: iamv1.SubjectType_SUBJECT_TYPE_USER, Id: teamCLIConfirmedUser}},
					Target: &iamv1.AccessTarget{Target: &iamv1.AccessTarget_Resources{Resources: &iamv1.AccessTargetResources{
						Resources: []*iamv1.ResourceRef{{Type: "iori.database", Id: dbCatalogSource}},
					}}},
				}
				raw, err := io.ReadAll(r.Body)
				var got iamv1.CreateAccessBindingRequest
				if err != nil || protojson.Unmarshal(raw, &got) != nil || !proto.Equal(want, &got) {
					t.Errorf("unexpected create request: %s", raw)
				}
			}
			_, _ = io.WriteString(w, reply(createOp, "Create", false))
		case "GET /operations/" + createOp:
			_, _ = io.WriteString(w, reply(createOp, "Create", true))
		case "GET " + bindingPath:
			_, _ = io.WriteString(w, binding(revoked.Load()))
		case "GET /iam/v1/projects/" + getTestProject + "/ioriGrants":
			if !migrator {
				t.Error("unexpected grant list read")
			}
			var rawBinding iamv1.AccessBinding
			err := protojson.Unmarshal([]byte(binding(revoked.Load())), &rawBinding)
			row, projectionErr := ioriclient.ProjectGrantDetails(&rawBinding, getTestProject, teamBinding)
			if err != nil || projectionErr != nil {
				t.Errorf("could not project list result: %v, %v", err, projectionErr)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(ioriclient.KanameProjectGrantList{Grants: []ioriclient.KanameProjectGrantDetails{row}})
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
		"--role", roleName, "--intent-file", filepath.Join(dir, roleName+"-create.json"), "-o", "json"}
	revoke := []string{"grant", "revoke", teamBinding, "--project", getTestProject, "--confirm", teamBinding, "--intent-file", filepath.Join(dir, roleName+"-revoke.json"), "-o", "json"}
	const createIntentFile, createOutput, revokeIntentFile = 11, 13, 9
	if migrator {
		create = append(create, "--database", "database/"+dbCatalogSource)
		revoke = append(revoke, "--database", "database/"+dbCatalogSource)
	}
	create = append(create, "--app", app, "--env", env)
	if scopedRevoke {
		revoke = append(revoke, "--account", adminProjectAccount, "--app", app, "--env", env)
	}
	changedApp, changedEnv := append([]string(nil), create...), append([]string(nil), create...)
	changedApp[len(changedApp)-3] = "iap-00000000000000000"
	changedEnv[len(changedEnv)-1] = "ien-00000000000000000"
	changedRole := slices.Clone(create[:createOutput+1])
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
			Revoke      string                               `json:"revokeCommand"`
		}
		grant := &receipt.Grant
		if json.Unmarshal(out.Bytes(), &receipt) != nil || receipt.OperationID != tc.op ||
			grant.RoleID != role || grant.Status != tc.status || grant.SubjectID != teamCLIConfirmedUser ||
			!slices.Equal(grant.Targets, wantTargets) || strings.Contains(out.String()+diag.String(), "private-label-content") {
			t.Fatalf("incorrect environment grant receipt: %s, %s", &out, &diag)
		}
		if scopedRevoke && tc.status == "ACTIVE" {
			words := strings.Fields(receipt.Revoke)
			if len(words) == 0 || words[0] != "iori" {
				t.Fatal("operator grant omitted the ready revoke command")
			}
			cmd, err := parseCommand(words[1:])
			if err != nil || cmd.name != "grant revoke" || cmd.resourceID != teamBinding || cmd.teamAccount != adminProjectAccount ||
				cmd.teamGrantTarget.ApplicationID != app || cmd.teamGrantTarget.EnvironmentID != env {
				t.Fatalf("operator grant gave an invalid revoke command: %s, %v", receipt.Revoke, err)
			}
			wide := slices.Clone(create)
			wide[createOutput] = "wide"
			var table bytes.Buffer
			if code := run(t.Context(), wide, &table, io.Discard); code != 0 ||
				!strings.Contains(table.String(), createOp) || !strings.Contains(table.String(), receipt.Revoke) {
				t.Fatalf("wide operator grant lost its operation or revoke command: %d, %s", code, &table)
			}
			var inspected bytes.Buffer
			if code := run(t.Context(), []string{"get", "grant/" + teamBinding, "--project", getTestProject, "-o", "json"}, &inspected, io.Discard); code != 0 ||
				!strings.Contains(inspected.String(), wantTargets[0].ID) || strings.Contains(inspected.String(), "private-label-content") {
				t.Fatalf("exact operator read did not project the grant: %d, %s", code, &inspected)
			}
		} else if receipt.Revoke != "" {
			t.Fatal("unexpected revoke command")
		}
	}
	wantCatalogReads := int32(2)
	if scopedRevoke {
		wantCatalogReads = 4
	}
	if catalogReads.Load() != wantCatalogReads || membershipReads.Load() != 1 || creates.Load() != 1 || revokes.Load() != 1 {
		t.Fatal("environment grant replay performed another preflight, create, or revoke")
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
			args[createIntentFile] = filepath.Join(dir, roleName+"-unauthorized-"+tc.name+".json")
			var out, diag bytes.Buffer
			code := run(t.Context(), args, &out, &diag)
			if code != 3 || out.Len() != 0 || rejected.Load() != 1 || creates.Load() != 1 ||
				!strings.Contains(diag.String(), tc.hint) || strings.Count(diag.String(), "iori auth login") != 1 {
				t.Fatalf("unexpected observer authentication exit %d with %d rejections: %s", code, rejected.Load(), &diag)
			}
		})
	}
	if migrator {
		var list bytes.Buffer
		if code := run(t.Context(), []string{"get", "grants", "--project", getTestProject, "-o", "wide"}, &list, io.Discard); code != 0 ||
			!strings.Contains(list.String(), "iori.database_migrator") || !strings.Contains(list.String(), "iori.database/"+dbCatalogSource) {
			t.Fatalf("project grants omitted the migrator binding: %d, %s", code, &list)
		}
		repeated := slices.Clone(revoke)
		repeated[revokeIntentFile] = filepath.Join(dir, roleName+"-revoke-again.json")
		if code := run(t.Context(), repeated, io.Discard, io.Discard); code != 2 || revokes.Load() != 1 {
			t.Fatalf("repeating a revoked grant sent another POST: %d, %d", code, revokes.Load())
		}
		changedSource := slices.Clone(create)
		changedSource[slices.Index(changedSource, "--database")+1] = "database/" + dbCatalogOther
		if code := run(t.Context(), changedSource, io.Discard, io.Discard); code != 1 || creates.Load() != 1 {
			t.Fatalf("the intent accepted a different database source: %d", code)
		}
		foreign := slices.Clone(create)
		foreign[createIntentFile] = filepath.Join(dir, roleName+"-foreign-source.json")
		sourceFlag := slices.Index(foreign, "--database")
		foreign[sourceFlag+1] = "database/db-" + strings.Repeat("c", 64)
		var diag bytes.Buffer
		if code := run(t.Context(), foreign, io.Discard, &diag); code != 5 || creates.Load() != 1 ||
			!strings.Contains(diag.String(), "database order not found in the selected environment") {
			t.Fatalf("foreign source reached Kaname or used an unexpected error: %d, %s", code, &diag)
		}
		originalHandler := kaname.Load()
		var duplicatePosts atomic.Int32
		var duplicate http.HandlerFunc = func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/iam/v1/accessBindings" {
				if checkBearer(w, r, nativeToken) {
					duplicatePosts.Add(1)
					w.WriteHeader(http.StatusConflict)
				}
				return
			}
			(*originalHandler)(w, r)
		}
		kaname.Store(&duplicate)
		defer kaname.Store(originalHandler)
		fresh := slices.Clone(create)
		fresh[createIntentFile] = filepath.Join(dir, roleName+"-duplicate.json")
		for range 2 {
			if code := run(t.Context(), fresh, io.Discard, io.Discard); code != 6 {
				t.Fatalf("duplicate binding returned exit %d", code)
			}
		}
		if duplicatePosts.Load() != 1 {
			t.Fatalf("duplicate outcome was replayed as a mutation: %d POSTs", duplicatePosts.Load())
		}
	}

}
