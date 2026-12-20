//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestContextVerifiesScopeAndPinsApplicationReadToItsBrowserUser(t *testing.T) {
	const account = "acc00000000000000009"
	const otherProject = "prj00000000000000009"
	const otherUser = "usr00000000000000009"
	var kanameToken, ioriToken, expectedProject atomic.Pointer[string]
	var apiCalls atomic.Int32
	kaname := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+*kanameToken.Load() {
			t.Error("unverified or mutating Kaname context request")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/iam/v1/me":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"subject": "user:" + adminProjectUserID, "userId": adminProjectUserID,
				"accounts": []map[string]string{{"accountId": adminProjectAccount, "accountName": "Personal"}},
			})
		case "/iam/v1/projects":
			projects := []map[string]string{}
			for _, pair := range [][2]string{{account, getTestProject}, {adminProjectAccount, otherProject}} {
				if filter := r.URL.Query().Get("accountId"); filter == "" || filter == pair[0] {
					projects = append(projects, map[string]string{"accountId": pair[0], "id": pair[1], "name": "default"})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"projects": projects})
		default:
			t.Error("unexpected Kaname context route")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	iori := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/iori/v1/applications" ||
			r.Header.Get("Authorization") != "Bearer "+*ioriToken.Load() {
			t.Error("application list used the wrong route or browser credential")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		project := r.URL.Query().Get("projectId")
		if want := expectedProject.Load(); want == nil || project != *want {
			t.Error("application list used a different project than the selected or explicit ID")
		}
		_, _ = io.WriteString(w, `{"applications":[]}`)
	})
	f := configureDirectKanameProfile(t, kaname)
	f.profile.APIURL, f.profile.Audience = iori.URL, iori.URL
	writeDirectKanameProfile(t, f.profile, authStatusFixtureProfile)
	native, err := f.profile.registrationLoginProfile()
	if err != nil {
		t.Fatal(err)
	}
	primaryPath, err := credentialPath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	nativePath, err := registrationCredentialPath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	token := f.save(t, nativePath, native, adminProjectUserID, "", "2", native.Audience, f.expires)
	kanameToken.Store(&token)
	current := f.save(t, primaryPath, f.profile, adminProjectUserID, adminProjectAccount, "2", f.profile.Audience, f.expires)
	ioriToken.Store(&current)

	check := func(command string, wantExit int, wantOutput, wantDiagnostic string) {
		t.Helper()
		var out, diag bytes.Buffer
		if got := run(t.Context(), strings.Fields(command), &out, &diag); got != wantExit ||
			!strings.Contains(out.String(), wantOutput) || !strings.Contains(diag.String(), wantDiagnostic) {
			t.Fatalf("%s: exit=%d, stdout=%q, stderr=%q", command, got, &out, &diag)
		}
	}
	check("get apps", 2, "", "context use --project")
	check("context use --project default", 2, "", "select an exact")
	check("context use --account= --project "+getTestProject, 2, "", "invalid value for --account")
	check("context use --account account/"+adminProjectAccount+" -o name", 0, "account/"+adminProjectAccount+"\n", "")
	check("get apps", 2, "", "Select a project")
	check("context use --project project/"+getTestProject+" -o json", 0, `"accountId":"`+account+`","projectId":"`+getTestProject+`"`, "")
	check("context current -o name", 0, "account/"+account+"\nproject/"+getTestProject+"\n", "")
	check("context use --account account/"+adminProjectAccount+" --project "+getTestProject, 1, "", "unavailable in that scope")
	expectedProject.Store(new(getTestProject))
	check("get apps -o json", 0, `"applications":[]`, "")
	if got := apiCalls.Load(); got != 1 {
		t.Fatalf("expected one scoped application read, got %d", got)
	}

	path, err := selectedContextPath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("context is not a private file")
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.Contains(data, []byte(current)) || bytes.Contains(data, []byte(token)) {
		t.Fatal("context is unreadable or contains an authentication token")
	}
	other := f.save(t, primaryPath, f.profile, otherUser, "", "2", f.profile.Audience, f.expires)
	ioriToken.Store(&other)
	check("context current", 3, "", "original Iori browser user")
	check("get apps", 3, "", "original Iori browser user")
	if apiCalls.Load() != 1 {
		t.Fatal("a different browser user used the saved scope")
	}
	expectedProject.Store(new(otherProject))
	check("get apps --project project/"+otherProject+" -o json", 0, `"applications":[]`, "")
	check("context clear -o json", 0, `"profile":"`+authStatusFixtureProfile+`"`, "")
	check("get apps", 2, "", "context use --project")
}

func TestProfileSetUsesOriginsFromCompleteTrustFile(t *testing.T) {
	f := configureAuthStatus(t)
	trust, err := profilePath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if exit := run(t.Context(), []string{"profile", "set", "bootstrap", "--trust-file", trust}, &stdout, &stderr); exit != 0 {
		t.Fatalf("setup from the complete trust profile failed, exit=%d, stderr=%q", exit, &stderr)
	}
	path, err := profilePath("bootstrap")
	if err != nil {
		t.Fatal(err)
	}
	p, err := loadProfile(path)
	if err != nil || p.APIURL != f.profile.APIURL || p.PortalURL != f.profile.PortalURL {
		t.Fatal("setup did not preserve the operator's origins")
	}
	if exit := run(t.Context(), []string{"profile", "set", "bootstrap", "--trust-file", trust, "--api-url", p.APIURL}, io.Discard, io.Discard); exit != 2 {
		t.Fatal("setup accepted an incomplete origin override")
	}
}
