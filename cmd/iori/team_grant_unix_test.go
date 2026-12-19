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
