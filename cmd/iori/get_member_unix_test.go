//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func TestGetAccountMemberRequiresOneAccountAndUser(t *testing.T) {
	t.Setenv("IORI_PROFILE", "default")
	scope := " --account " + teamCLIAccount
	exact := "get member " + teamCLIConfirmedUser + scope
	for _, line := range []string{
		exact, "get member/" + teamCLIConfirmedUser + scope, "get" + scope + " -o name member " + teamCLIConfirmedUser,
	} {
		cmd, err := parseCommand(strings.Fields(line))
		if err != nil || cmd.name != "member get" || cmd.parentID != teamCLIAccount || cmd.resourceID != teamCLIConfirmedUser {
			t.Fatalf("get member lost its account or user: %v", err)
		}
	}
	for _, line := range []string{
		"get member", "get members" + scope, "get member" + scope, "get member " + teamCLIConfirmedUser,
		"get member " + teamCLIEmail + scope, "get member " + teamCLIMembership + scope,
		"get member " + teamCLIConfirmedUser + " --account " + teamCLIProject,
		"get member/" + teamCLIConfirmedUser + "/private" + scope, exact + " extra", exact + scope,
		exact + " --account=", exact + " --email " + teamCLIEmail, exact + " --project=", exact + " --env=", exact + " --app=",
		exact + " --page-size 2", exact + " --page-token private",
	} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields(line), &out, &diag); code != 2 || out.Len() != 0 || diag.Len() == 0 {
			t.Fatalf("unsupported member lookup returned exit %d, stdout %q, stderr %q", code, &out, &diag)
		}
		assertTeamCLIPrivate(t, diag.String())
	}
}

func TestGetAccountMemberCLIAndAttachedConsole(t *testing.T) {
	const profileName = "default"
	const exactURI = "/iam/v1/accounts/" + teamCLIAccount + "/memberships?filter=userId%3D%22" + teamCLIConfirmedUser + "%22&pageSize=2"
	const absent = "Kaname account membership was not found\n"
	const invalid = "Kaname did not return the requested account membership\n"
	f := configureAuthStatus(t)
	t.Setenv("IORI_PROFILE", profileName)
	type reply struct {
		status int
		body   string
	}
	var calls atomic.Int32
	var answer atomic.Pointer[reply]
	var registrationToken atomic.Pointer[string]
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodGet || r.URL.RequestURI() != exactURI || r.ContentLength != 0 || r.Header.Get("Cookie") != "" ||
			r.Header.Get("Authorization") != "Bearer "+*registrationToken.Load() {
			t.Error("expected only one filtered, authenticated membership read")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		response := answer.Load()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(response.status)
		_, _ = io.WriteString(w, response.body)
	}))
	t.Cleanup(server.Close)
	primary := f.profile
	primary.Issuer = server.URL
	primary.CAFile = filepath.Join(f.dir, "ca.pem")
	writeFixture(t, primary.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	configPath, err := profilePath(profileName)
	if err != nil {
		t.Fatal(err)
	}
	config, err := json.Marshal(primary)
	if err != nil {
		t.Fatal(err)
	}
	if err := trustedfile.WritePrivate(configPath, config); err != nil {
		t.Fatal(err)
	}
	native, err := primary.registrationLoginProfile()
	if err != nil {
		t.Fatal(err)
	}
	primaryPath, err := credentialPath(profileName)
	if err != nil {
		t.Fatal(err)
	}
	nativePath, err := registrationCredentialPath(profileName)
	if err != nil {
		t.Fatal(err)
	}
	writeLogin := func(path string, p profile, user string) string {
		t.Helper()
		return f.save(t, path, p, user, "", registrationACR, p.Audience, f.expires)
	}
	base := "get member " + teamCLIConfirmedUser + " --account " + teamCLIAccount
	qualified := "get member/" + teamCLIConfirmedUser + " --account " + teamCLIAccount
	attachedCtx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, f.dir)
	var primaryToken, nativeToken string
	check := func(line string, attached bool, code, requests int, diagnostic string) string {
		t.Helper()
		before := calls.Load()
		var out, diag bytes.Buffer
		args := strings.Fields(line)
		var got int
		if attached {
			got = runAttachedAdminCommand(attachedCtx, args, &out, &diag)
		} else {
			got = run(t.Context(), args, &out, &diag)
		}
		assertTeamCLIPrivate(t, out.String()+diag.String())
		for _, token := range []string{primaryToken, nativeToken} {
			if token != "" && strings.Contains(out.String()+diag.String(), token) {
				t.Fatal("get member disclosed a cached credential")
			}
		}
		if got != code || calls.Load()-before != int32(requests) || (code == 0 && diag.Len() != 0) ||
			(code != 0 && (out.Len() != 0 || !strings.Contains(diag.String(), diagnostic))) {
			t.Fatalf("get member returned exit %d after %d requests, stdout %q, stderr %q", got, calls.Load()-before, &out, &diag)
		}
		return out.String()
	}
	check(base, false, 3, 0, "auth login --profile default")
	primaryToken = writeLogin(primaryPath, primary, adminProjectUserID)
	check(qualified, true, 3, 0, "auth login --registration")
	writeLogin(nativePath, native, teamCLICandidate)
	check(qualified, true, 3, 0, "auth login --registration")
	check(qualified+" --profile foreign", true, 2, 0, "uses the installed Iori profile")
	nativeToken = writeLogin(nativePath, native, adminProjectUserID)
	registrationToken.Store(&nativeToken)

	member := fmt.Sprintf(`{"id":%q,"accountId":%q,"userId":%q,"state":"ACTIVE","accountName":%q,"invitedBy":%q,`+
		`"createdAt":"2026-12-15T00:00:00Z","updatedAt":"2026-12-15T00:01:00Z"}`,
		teamCLIMembership, teamCLIAccount, teamCLIConfirmedUser, teamCLIEmail, adminProjectUserID)
	jsonFormat := fmt.Sprintf(`{"membershipId":%q,"accountId":%q,"userId":%q,"state":"ACTIVE"}`+"\n",
		teamCLIMembership, teamCLIAccount, teamCLIConfirmedUser)
	active := `{"memberships":[` + member + `]}`
	answer.Store(&reply{http.StatusOK, strings.Replace(active, "ACTIVE", "PENDING", 1)})
	if got := check(base+" -o json", false, 0, 1, ""); got != strings.Replace(jsonFormat, "ACTIVE", "PENDING", 1) {
		t.Fatal("membership lookup lost the pending state")
	}
	answer.Store(&reply{http.StatusOK, active})
	for _, useAttach := range []bool{false, true} {
		for _, line := range []string{base, qualified} {
			if check(line+" -o json", useAttach, 0, 1, "") != jsonFormat ||
				check(line+" -o name", useAttach, 0, 1, "") != "member/"+teamCLIConfirmedUser+"\n" {
				t.Fatal("membership lookup did not return the active state and canonical name")
			}
			for _, format := range []string{"table", "wide"} {
				got := check(line+" -o "+format, useAttach, 0, 1, "")
				if !strings.Contains(got, "STATE") || !strings.Contains(got, "USER ID") || !strings.Contains(got, "ACCOUNT ID") ||
					!strings.Contains(got, "ACTIVE") || !strings.Contains(got, teamCLIConfirmedUser) || !strings.Contains(got, teamCLIAccount) ||
					(strings.Contains(got, "MEMBERSHIP ID") && strings.Contains(got, teamCLIMembership)) != (format == "wide") {
					t.Fatal("membership lookup did not render the current state and identifiers")
				}
			}
		}
	}
	for _, tc := range []struct {
		name, body, diagnostic string
		status, code           int
	}{
		{"empty result", `{"memberships":[]}`, absent, http.StatusOK, 5},
		{"denied", `{"message":"` + teamCLIEmail + `"}`, "Kaname denied the request\n", http.StatusForbidden, 4},
		{"wrong user", strings.Replace(active, teamCLIConfirmedUser, teamCLICandidate, 1), invalid, http.StatusOK, 1},
		{"wrong account", strings.Replace(active, teamCLIAccount, adminProjectAccount, 1), invalid, http.StatusOK, 1},
		{"duplicate", `{"memberships":[` + member + `,` + member + `]}`, invalid, http.StatusOK, 1},
		{"next page", strings.TrimSuffix(active, "}") + `,"nextPageToken":"` + teamCLIPrivate + `"}`, invalid, http.StatusOK, 1},
		{"unknown state", strings.Replace(active, "ACTIVE", "STATE_UNSPECIFIED", 1), invalid, http.StatusOK, 1},
		{"invalid membership ID", strings.Replace(active, teamCLIMembership, teamCLIPrivate, 1), invalid, http.StatusOK, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer.Store(&reply{tc.status, tc.body})
			check(qualified+" -o json", true, tc.code, 1, tc.diagnostic)
		})
	}
}
