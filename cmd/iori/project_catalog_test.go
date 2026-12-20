//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ioricred"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func TestIoriProjectCatalogUsesOnlyTheSelectedUsersRegistration(t *testing.T) {
	const name = "catalog-profile"
	const otherUser = "usr00000000000000002"
	const accountName = "Personal"
	const projectName = "fixture project"

	dir := protectedTestDirectory(t)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("XDG_STATE_HOME", dir)
	t.Setenv("IORI_PROFILE", "other-profile")
	fileVariables := []string{"IORI_TOKEN_FILE", vaultTokenFileEnv, vaultAudienceEnv, vaultClientIDEnv}
	for _, variable := range fileVariables {
		t.Setenv(variable, "")
		if err := os.Unsetenv(variable); err != nil {
			t.Fatal(err)
		}
	}

	var requests atomic.Int32
	var foreignUser, directGrant, largePage, accountFilter atomic.Bool
	const partnerAccount = "acc00000000000000009"
	const partnerProject = "prj00000000000000009"
	var registrationToken atomic.Pointer[string]
	var projectCreate atomic.Pointer[http.HandlerFunc]
	var lostMembership atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+*registrationToken.Load() || r.Header.Get("Cookie") != "" {
			t.Error("project catalog did not use a read authenticated as the current Kaname user")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if handler := projectCreate.Load(); handler != nil && r.URL.Path != "/iam/v1/me" {
			(*handler)(w, r)
			return
		}
		if r.Method != http.MethodGet {
			t.Error("unexpected write outside project creation")
			w.WriteHeader(400)
			return
		}
		switch r.URL.Path {
		case "/iam/v1/me":
			if lostMembership.Load() {
				t.Error("resume incorrectly required the account catalog after a membership change")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			user := adminProjectUserID
			if foreignUser.Load() {
				user = otherUser
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"subject": "user:" + user, "userId": user,
				"email": "sensitive@example.invalid", "systemAdmin": true,
				"accounts": []map[string]any{{"accountId": adminProjectAccount, "accountName": accountName, "roles": []string{"sensitive-iam-role"}}}})
		case "/iam/v1/projects":
			expectedQuery := "pageSize=25"
			if accountFilter.Load() {
				expectedQuery = "accountId=" + adminProjectAccount + "&" + expectedQuery
			}
			if r.URL.RawQuery != expectedQuery {
				t.Error("project catalog used an incorrect account filter")
			}
			if largePage.Load() {
				labels := make(map[string]string, 64)
				for i := range 64 {
					labels[fmt.Sprintf("functional-test-label-number-%02d", i)] = strings.Repeat("x", 62)
				}
				projects := make([]map[string]any, 25)
				for i := range projects {
					projects[i] = map[string]any{"id": fmt.Sprintf("prj%017d", i+1), "accountId": adminProjectAccount, "name": fmt.Sprintf("service-%02d", i), "labels": labels}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"projects": projects})
				return
			}
			if directGrant.Load() {
				_ = json.NewEncoder(w).Encode(map[string]any{"projects": []map[string]string{
					{"id": partnerProject, "accountId": partnerAccount, "name": "Shared"}}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"projects": []map[string]string{
				{"id": adminProjectFixtureID, "accountId": adminProjectAccount, "name": projectName}}})
		default:
			t.Error("project catalog reached an unexpected endpoint")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	keyFile, caFile := filepath.Join(dir, "kaname.pem"), filepath.Join(dir, "ca.pem")
	writeFixture(t, keyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	writeFixture(t, caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	primary := profile{
		APIURL: "https://iori.invalid", PortalURL: "https://iori-login.invalid",
		Issuer: server.URL, Audience: "iori-fixture", PortalClientID: "iori-cli", CAFile: caFile,
		Registration: &registrationProfile{PortalURL: "https://iori-registration.invalid", PortalClientID: "registration-cli"},
		Keys:         []ioricred.KeyConfig{{ID: "test-key", Algorithm: "EdDSA", PEMFile: keyFile}},
	}
	configPath, err := profilePath(name)
	if err != nil {
		t.Fatal(err)
	}
	writeJSON := func(path string, value any) {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil || trustedfile.WritePrivate(path, raw) != nil {
			t.Fatal("cannot write protected project catalog fixture")
		}
	}
	writeJSON(configPath, primary)
	native, err := primary.registrationLoginProfile()
	if err != nil {
		t.Fatal(err)
	}
	primaryPath, err := credentialPath(name)
	if err != nil {
		t.Fatal(err)
	}
	nativePath, err := registrationCredentialPath(name)
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Now().UTC().Truncate(time.Second).Add(-time.Second)
	expiry := issued.Add(time.Minute)
	writeLogin := func(path string, configured profile, user, token string) {
		t.Helper()
		writeJSON(path, storedCredential{
			APIOrigin: configured.APIURL, PortalOrigin: configured.PortalURL, AccessToken: token,
			SubjectID: "user:" + user, ClientID: configured.PortalClientID, ExpiresAt: expiry,
		})
	}
	primaryToken := signRegistrationFixture(t, private, primary.Issuer, adminProjectUserID, primary.PortalClientID, "1", primary.Audience, issued, expiry)
	nativeToken := signRegistrationFixture(t, private, native.Issuer, adminProjectUserID, native.PortalClientID, "2", native.Audience, issued, expiry)
	foreignToken := signRegistrationFixture(t, private, native.Issuer, otherUser, native.PortalClientID, "2", native.Audience, issued, expiry)
	registrationToken.Store(&nativeToken)

	checkLogin := func(t *testing.T, hint string) {
		t.Helper()
		projects, err := listIoriProjects(t.Context(), name, "")
		if err == nil || !strings.Contains(err.Error(), hint) || len(projects) != 0 || requests.Load() != 0 {
			t.Fatal("expected a login hint without a Kaname request or projects")
		}
		for _, token := range []string{primaryToken, nativeToken, foreignToken} {
			if strings.Contains(err.Error(), token) {
				t.Fatal("project catalog error exposed a credential")
			}
		}
	}
	t.Run("missing primary browser login", func(t *testing.T) {
		checkLogin(t, "iori auth login --profile "+name)
	})
	writeLogin(primaryPath, primary, adminProjectUserID, primaryToken)
	t.Run("missing registration login", func(t *testing.T) {
		checkLogin(t, "iori auth login --registration --profile "+name)
	})
	writeLogin(nativePath, native, otherUser, foreignToken)
	t.Run("registration belongs to another user", func(t *testing.T) {
		checkLogin(t, "iori auth login --registration --profile "+name)
	})
	writeLogin(nativePath, native, adminProjectUserID, nativeToken)
	writeFixture(t, primaryPath, []byte(primaryToken))
	t.Run("raw stored file is rejected", func(t *testing.T) {
		checkLogin(t, "iori auth login --profile "+name)
	})
	writeLogin(primaryPath, primary, adminProjectUserID, primaryToken)
	for _, variable := range fileVariables {
		t.Run("reject "+variable, func(t *testing.T) {
			t.Setenv(variable, "")
			checkLogin(t, "iori auth login")
		})
	}

	want := ioriclient.KanameProject{ID: adminProjectFixtureID, Name: projectName, AccountID: adminProjectAccount, AccountName: accountName}
	t.Run("get accounts only discloses names and ids from WhoAmI", func(t *testing.T) {
		for _, tc := range []struct {
			args, expected string
			code           int32
			calls          int32
		}{
			{"get accounts", "Personal", 0, 1},
			{"get account " + adminProjectAccount + " -o wide", adminProjectAccount, 0, 1},
			{"get accounts -o name", "account/" + adminProjectAccount, 0, 1},
			{"get accounts -o json", `{"accounts":[{"accountId":"` + adminProjectAccount + `","name":"Personal"}]}`, 0, 1},
			{"get account/" + adminProjectAccount + " -o json", `{"accountId":"` + adminProjectAccount + `","name":"Personal"}`, 0, 1},
			{"get account/" + partnerAccount, "", 1, 1},
			{"get project/" + adminProjectFixtureID + " -o json", `"projectId":"` + adminProjectFixtureID + `"`, 0, 2},
			{"get project " + partnerProject, "", 1, 2},
		} {
			before := requests.Load()
			var out, diag bytes.Buffer
			code := run(t.Context(), append(strings.Fields(tc.args), "--profile", name), &out, &diag)
			if int32(code) != tc.code || (code == 0 && diag.Len() != 0) || (code != 0 && (out.Len() != 0 || diag.Len() == 0)) ||
				!strings.Contains(out.String(), tc.expected) || strings.Contains(out.String()+diag.String(), "sensitive") ||
				strings.Contains(out.String(), "systemAdmin") || strings.Contains(out.String(), nativeToken) || requests.Load() != before+tc.calls {
				t.Fatalf("unexpected account/project scope or metadata for %q: code %d, %d bytes", tc.args, code, out.Len())
			}
		}
	})
	t.Run("explicit filter is checked before rendering", func(t *testing.T) {
		accountFilter.Store(true)
		defer accountFilter.Store(false)
		defer directGrant.Store(false)
		var names, hints bytes.Buffer
		if code := run(t.Context(), []string{"get", "accounts", "-o", "name", "--profile", name}, &names, &hints); code != 0 || hints.Len() != 0 {
			t.Fatalf("could not select an account: code %d, diagnostic %q", code, &hints)
		}
		account := strings.TrimSuffix(names.String(), "\n")
		for _, mixed := range []bool{false, true} {
			directGrant.Store(mixed)
			var out, diag bytes.Buffer
			code := run(t.Context(), []string{"get", "projects", "--account", account, "--profile", name}, &out, &diag)
			if !mixed && (code != 0 || !strings.Contains(out.String(), adminProjectFixtureID) || diag.Len() != 0) {
				t.Fatal("missing visible project in selected account")
			}
			if mixed && (code != 1 || out.Len() != 0 || strings.Contains(diag.String(), partnerProject)) {
				t.Fatal("displayed a project returned for a different account")
			}
		}
	})
	t.Run("selected profile returns the current projects", func(t *testing.T) {
		before := requests.Load()
		projects, err := listIoriProjects(t.Context(), name, "")
		if err != nil || len(projects) != 1 || projects[0] != want || requests.Load() != before+2 {
			t.Fatalf("unexpected project catalog result: %v", err)
		}
	})
	t.Run("get projects uses the same two scoped calls", func(t *testing.T) {
		for _, format := range []string{"table", "wide", "name", "json"} {
			before := requests.Load()
			var out, diag bytes.Buffer
			code := run(t.Context(), []string{"get", "projects", "--profile", name, "-o", format}, &out, &diag)
			if code != 0 || diag.Len() != 0 || !strings.Contains(out.String(), want.ID) || requests.Load() != before+2 ||
				strings.Contains(out.String(), nativeToken) || strings.Contains(out.String(), primaryToken) {
				t.Fatalf("get projects -o %s returned %d, diagnostics %s", format, code, &diag)
			}
			if format == "json" && !json.Valid(out.Bytes()) {
				t.Fatal("expected machine-readable project output")
			}
		}
	})
	t.Run("admin project list shares the same catalog", func(t *testing.T) {
		before := requests.Load()
		t.Setenv("IORI_PROFILE", name)
		var stdout bytes.Buffer
		if code := runAdminProject(t.Context(), []string{"list"}, &stdout, io.Discard); code != 0 {
			t.Fatalf("admin project list returned %d", code)
		}
		var result struct {
			Projects []ioriclient.KanameProject `json:"projects"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil || len(result.Projects) != 1 || result.Projects[0] != want ||
			strings.Contains(stdout.String(), nativeToken) || requests.Load() != before+2 {
			t.Fatal("admin project list returned an unexpected result")
		}
	})
	t.Run("Kaname returns complete projects with labels", func(t *testing.T) {
		largePage.Store(true)
		defer largePage.Store(false)
		var out, diag bytes.Buffer
		code := run(t.Context(), []string{"get", "projects", "--profile", name, "-o", "json"}, &out, &diag)
		if code != 0 || !strings.Contains(out.String(), "service-24") || strings.Contains(out.String(), "functional-test-label") || diag.Len() != 0 {
			t.Fatal("a valid label-rich page was rejected or exposed unnecessary labels")
		}
	})
	t.Run("direct project grant outside the account memberships", func(t *testing.T) {
		before := requests.Load()
		directGrant.Store(true)
		defer directGrant.Store(false)
		projects, err := listIoriProjects(t.Context(), name, "")
		if err != nil || len(projects) != 1 || projects[0] != (ioriclient.KanameProject{ID: partnerProject, AccountID: partnerAccount, Name: "Shared"}) || requests.Load() != before+2 {
			t.Fatal("missing directly shared project or unexpected account disclosure")
		}
		var out bytes.Buffer
		if err := writeProjectCatalog(&out, "table", projects); err != nil || !strings.Contains(out.String(), partnerAccount) || strings.Contains(out.String(), accountName) {
			t.Fatal("expected only the disclosed account ID for a directly shared project")
		}
	})
	t.Run("project creation recovers the same operation", func(t *testing.T) {
		testProjectCreationCLI(t, name, dir, &projectCreate, &lostMembership)
	})
	t.Run("Kaname response for another user stops account lookup", func(t *testing.T) {
		before := requests.Load()
		foreignUser.Store(true)
		projects, err := listIoriProjects(t.Context(), name, "")
		if err == nil || !strings.Contains(err.Error(), "different user") || len(projects) != 0 || requests.Load() != before+1 {
			t.Fatal("an unexpected Kaname user was allowed to reach project lookup")
		}
	})
}
