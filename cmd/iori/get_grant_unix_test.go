//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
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

func TestGetGrantCLIAndAttachedAdminUseVerifiedUser(t *testing.T) {
	const profileName = "default"
	dir := protectedFixtureDir(t)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("XDG_STATE_HOME", dir)
	t.Setenv("IORI_PROFILE", profileName)
	for _, variable := range []string{"IORI_TOKEN_FILE", vaultTokenFileEnv, vaultAudienceEnv, vaultClientIDEnv} {
		t.Setenv(variable, "")
		if err := os.Unsetenv(variable); err != nil {
			t.Fatal(err)
		}
	}

	var calls atomic.Int32
	var denied, listing atomic.Bool
	var registrationToken atomic.Pointer[string]
	var observerIori, observerKaname atomic.Pointer[http.HandlerFunc]
	iori := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handler := observerIori.Load(); handler != nil {
			(*handler)(w, r)
			return
		}
		t.Error("unexpected Iori grant request")
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(iori.Close)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handler := observerKaname.Load(); handler != nil {
			(*handler)(w, r)
			return
		}
		calls.Add(1)
		wantPath := "/iam/v1/accessBindings/" + getGrantTestBinding
		if listing.Load() {
			wantPath = "/iam/v1/projects/" + getTestProject + "/ioriGrants"
		}
		if r.Method != http.MethodGet || r.URL.RequestURI() != wantPath ||
			r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Cookie") != "" ||
			r.Header.Get("Authorization") != "Bearer "+*registrationToken.Load() || r.ContentLength != 0 {
			t.Error("grant command used an unexpected request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if denied.Load() {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"message":"private@example.invalid"}`)
			return
		}
		if listing.Load() {
			fmt.Fprintf(w, `{"grants":[{"bindingId":%q,"projectId":%q,"roleId":%q,"subjectType":"service_account",`+
				`"subjectId":%q,"targetType":"resources","targets":[{"type":"iam.project","id":%q}],"status":"ACTIVE"}]}`,
				getGrantTestBinding, getTestProject, adminProjectViewerRole, adminProjectReader, getTestProject)
			return
		}
		fmt.Fprintf(w, `{"id":%q,"scopeType":"iam.project","scopeId":%q,"roleId":%q,"status":"ACTIVE",`+
			`"subjectType":"service_account","subjectId":%q,"subjects":[{"type":"SUBJECT_TYPE_SERVICE_ACCOUNT","id":%q}],`+
			`"target":{"resources":{"resources":[{"type":"iam.project","id":%q}]}},"grantedByUserId":%q,`+
			`"labels":{"email":"private@example.invalid"},"accessLabels":{"owner":"private-label"},`+
			`"createdAt":"2026-12-15T00:00:00Z","materializedAt":"2026-12-15T00:00:01Z"}`,
			getGrantTestBinding, getTestProject, adminProjectViewerRole, adminProjectReader, adminProjectReader, getTestProject, adminProjectUserID)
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
		APIURL: iori.URL, PortalURL: "https://iori-login.invalid",
		Issuer: server.URL, Audience: "iori-fixture", PortalClientID: "iori-cli", CAFile: caFile,
		Registration: &registrationProfile{PortalURL: "https://iori-registration.invalid", PortalClientID: "registration-cli",
			GrantAccounts: ioriclient.ProjectGrantAccounts{ReaderID: adminProjectReader, ControllerID: adminProjectControl}},
		Keys: []ioricred.KeyConfig{{ID: "test-key", Algorithm: "EdDSA", PEMFile: keyFile}},
	}
	writeJSON := func(path string, value any) {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil || trustedfile.WritePrivate(path, raw) != nil {
			t.Fatal("cannot write protected grant fixture")
		}
	}
	cfgPath, err := profilePath(profileName)
	if err != nil {
		t.Fatal(err)
	}
	writeJSON(cfgPath, primary)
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
	issued := time.Now().UTC().Truncate(time.Second).Add(-time.Second)
	expiry := issued.Add(time.Minute)
	writeLogin := func(path string, configured profile, user string) string {
		t.Helper()
		token := signRegistrationFixture(t, private, configured.Issuer, user, configured.PortalClientID, registrationACR, configured.Audience, issued, expiry)
		writeJSON(path, storedCredential{
			APIOrigin: configured.APIURL, PortalOrigin: configured.PortalURL, AccessToken: token,
			SubjectID: "user:" + user, ClientID: configured.PortalClientID, ExpiresAt: expiry,
		})
		return token
	}
	primaryToken := writeLogin(primaryPath, primary, adminProjectUserID)
	nativeToken := writeLogin(nativePath, native, adminProjectUserID)
	registrationToken.Store(&nativeToken)

	var out, diag bytes.Buffer
	args := []string{"get", "grant/" + getGrantTestBinding, "--project", getTestProject, "-o", "json"}
	if code := run(t.Context(), args, &out, &diag); code != 0 || calls.Load() != 1 || diag.Len() != 0 {
		t.Fatalf("CLI received %d grant reads, code %d, diagnostic %q", calls.Load(), code, diag.String())
	}
	for _, hidden := range []string{primaryToken, nativeToken, "private", "grantedByUserId", "materializedAt", "createdAt", "labels", "accessLabels"} {
		if strings.Contains(out.String(), hidden) {
			t.Fatal("grant JSON disclosed an extra field or credential")
		}
	}
	cliJSON := out.String()
	if !strings.Contains(cliJSON, `"subjectId":"`+adminProjectReader+`"`) || !strings.Contains(cliJSON, `"status":"ACTIVE"`) {
		t.Fatal("CLI did not display the actual assignment and lifecycle status")
	}

	ctx := t.Context()
	out.Reset()
	if code := runAttachedAdminCommand(ctx, args, &out, &diag); code != 0 || calls.Load() != 2 || diag.Len() != 0 || out.String() != cliJSON {
		t.Fatalf("attached command received %d grant reads, code %d, diagnostic %q", calls.Load(), code, diag.String())
	}
	out.Reset()
	if code := runAttachedAdminCommand(ctx, append(args, "--profile", "foreign"), &out, &diag); code != 2 || calls.Load() != 2 ||
		out.Len() != 0 || !strings.Contains(diag.String(), "uses the installed Iori profile") {
		t.Fatal("attached command was allowed to cross profiles")
	}
	diag.Reset()
	denied.Store(true)
	if code := runAttachedAdminCommand(ctx, args, &out, &diag); code != 4 || calls.Load() != 3 || out.Len() != 0 ||
		strings.Contains(diag.String(), "private") {
		t.Fatal("attached command did not respect Kaname's denial")
	}
	diag.Reset()
	listing.Store(true)
	listArgs := []string{"get", "grants", "--project", getTestProject, "-o", "json"}
	if code := runAttachedAdminCommand(ctx, listArgs, &out, &diag); code != 4 || calls.Load() != 4 || out.Len() != 0 ||
		strings.Contains(diag.String(), "private") {
		t.Fatal("attached list did not respect Kaname's denial")
	}
	denied.Store(false)
	diag.Reset()
	if code := runAttachedAdminCommand(ctx, listArgs, &out, &diag); code != 0 || calls.Load() != 5 || diag.Len() != 0 ||
		out.String() != `{"grants":[`+strings.TrimSpace(cliJSON)+"]}\n" {
		t.Fatalf("attached list differed from the scoped project grant, code %d, diagnostic %q", code, &diag)
	}
	t.Run("observer lifecycle", func(t *testing.T) {
		testTeamObserverGrantCLI(t, dir, primaryToken, nativeToken, &observerIori, &observerKaname)
	})
	out.Reset()
	writeLogin(nativePath, native, "usr00000000000000002")
	for _, command := range [][]string{args, listArgs} {
		diag.Reset()
		if code := runAttachedAdminCommand(ctx, command, &out, &diag); code != 3 || calls.Load() != 5 || out.Len() != 0 ||
			!strings.Contains(diag.String(), "auth login --registration") {
			t.Fatal("attached command accepted another user's registration login")
		}
	}
}

func TestAttachedAdminSessionDispatchesGetGrant(t *testing.T) {
	for _, variable := range []string{"IORI_TOKEN_FILE", vaultTokenFileEnv, vaultAudienceEnv, vaultClientIDEnv} {
		t.Setenv(variable, "")
		if err := os.Unsetenv(variable); err != nil {
			t.Fatal(err)
		}
	}
	dir := protectedFixtureDir(t)
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, dir)
	input := strings.NewReader("iori get --help\nget grant " + getGrantTestBinding + " --project " + getTestProject + " --profile foreign\nexit\n")
	var out, diag bytes.Buffer
	if code := adminSession(ctx, dir, profile{}, input, &out, &diag); code != 2 ||
		!strings.Contains(out.String(), "get grant BINDING_ID --project PROJECT_ID") ||
		!strings.Contains(diag.String(), "uses the installed Iori profile") {
		t.Fatalf("grant command did not reach the attached console parser: code %d, diagnostics %q", code, diag.String())
	}
}
