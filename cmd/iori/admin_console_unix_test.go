//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/ioricred"
)

func TestAdminConsoleConfiguresTheThreeInstalledProfiles(t *testing.T) {
	dir := protectedFixtureDir(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	spki := filepath.Join(dir, "issuer.pem")
	writeFixture(t, spki, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	x := base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, 32)))
	y := base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, 32)))
	jwks := fmt.Sprintf(`{"keys":[{"kid":"current","alg":"ES256","use":"sig","kty":"EC","crv":"P-256","x":%q,"y":%q}]}`, x, y)
	const path = "/.well-known/kaname/jwks.json"
	service := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RequestURI() != path || r.Header.Get("Authorization") != "" ||
			r.Header.Get("Cookie") != "" || len(r.TLS.PeerCertificates) > 0 {
			t.Error("unexpected credential or path on key discovery")
		}
		w.Header().Set("Content-Type", "application/jwk-set+json")
		fmt.Fprint(w, jwks)
	}))
	defer service.Close()
	ca := filepath.Join(dir, "ca.crt")
	writeFixture(t, ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: service.Certificate().Raw}))
	for k, v := range map[string]string{
		"PRIMARY_ORIGIN": "https://iori.test", "PRIMARY_AUDIENCE": "https://iori.test", "PRIMARY_CLIENT_ID": "cli1",
		"VAULT_ORIGIN": "https://vault.test", "VAULT_AUDIENCE": "https://openbao.test", "VAULT_CLIENT_ID": "cli2",
		"REGISTRATION_ORIGIN": "https://register.test", "REGISTRATION_CLIENT_ID": "cli3", "KANAME_ORIGIN": "https://kaname.test:9096",
		"KANAME_CA_FILE": ca, "CA_FILE": ca, "CLUSTER_ID": "kind-iori", "OIDC_ISSUER": "https://kubernetes.default.svc.cluster.local",
		"OIDC_PUBLIC_KEY_FILE": spki, "WORKLOAD_AUDIENCE": "https://openbao.test/workload",
		"READER_ID": adminProjectReader, "CONTROLLER_ID": adminProjectControl,
	} {
		t.Setenv("IORI_ADMIN_"+k, v)
	}
	p, err := adminLoginProfile(t.Context(), service.URL+path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	saved := filepath.Join(dir, "local.json")
	writeFixture(t, saved, data)
	p, err = loadProfile(saved)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.verifier(); err != nil || p.PortalClientID != "cli1" || p.Vault.PortalClientID != "cli2" ||
		p.Registration.PortalClientID != "cli3" || p.Registration.WorkloadFederation.ClusterID != "kind-iori" ||
		p.Registration.GrantAccounts.ReaderID != adminProjectReader || p.Registration.GrantAccounts.ControllerID != adminProjectControl {
		t.Fatal("the installed profiles did not survive a file round trip")
	}
	p.Keys = []ioricred.KeyConfig{{ID: "extra"}}
	if _, err = p.verifier(); err == nil {
		t.Fatal("accepted mixed trust sources")
	}
	t.Setenv("IORI_ADMIN_VAULT_CLIENT_ID", "cli1")
	if _, err = adminLoginProfile(t.Context(), service.URL+path); err == nil {
		t.Fatal("accepted a reused OAuth client")
	}
}

func TestAdminJWKSRejectsUnexpectedResponses(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     int
		mime, body string
	}{
		{"redirect", 302, "application/json", "{}"}, {"html", 200, "text/html", "{}"},
		{"too large", 200, "application/json", strings.Repeat("x", 16385)}, {"empty", 200, "application/json", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/" {
					t.Error("followed a redirect")
				}
				w.Header().Set("Content-Type", tc.mime)
				w.Header().Set("Location", "/redirect")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer service.Close()
			path := filepath.Join(protectedFixtureDir(t), "ca.pem")
			writeFixture(t, path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: service.Certificate().Raw}))
			if _, err := adminSigningKeys(t.Context(), service.URL, path); err == nil {
				t.Error("accepted unexpected key set response")
			}
		})
	}
}

func TestAdminSessionErasesCredentialsAndUserFiles(t *testing.T) {
	dir := protectedFixtureDir(t)
	if err := prepareAdminWorkspace(dir); err != nil {
		t.Fatal(err)
	}
	sessionRoot := filepath.Join(dir, "private")
	if err := prepareAdminWorkspace(dir); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", dir)
	for _, unset := range []string{"IORI_TOKEN_FILE", vaultTokenFileEnv, vaultAudienceEnv, vaultClientIDEnv} {
		t.Setenv(unset, "")
		if err := os.Unsetenv(unset); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		input  string
		status int
	}{
		{"put config.json\n{\"v\":\"private-fixture-data\"}\n.\nhelp\nexit\n", 0},
		{"put config.json\n.\nexit\n", 2},
		{"put config.json\nprivate-fixture-data\n.\nput config.json\nexit\n.\nexit\n", 2},
		{"put config.json\n" + strings.Repeat("x", 256<<10) + "\nhelp\n.\nexit\n", 3},
		{"put config.json\nprivate-fixture-data\n", 3}, {"put ../outside\n", 2}, {"admin pod\n", 2},
		{"iori admin pod\n", 2}, {"iori get --help\nexit\n", 0},
	} {
		var out, diagnostics bytes.Buffer
		got := adminSession(t.Context(), sessionRoot, profile{}, strings.NewReader(tc.input), &out, &diagnostics)
		if got != tc.status || os.Getenv("XDG_STATE_HOME") != dir || strings.Contains(out.String()+diagnostics.String(), "private-fixture-data") {
			t.Errorf("console returned %d or leaked user data, want %d", got, tc.status)
		}
		if entries, err := os.ReadDir(sessionRoot); err != nil || len(entries) > 0 {
			t.Error("session files outlived the console")
		}
	}
	for _, sub := range []string{"register", "console"} {
		var help bytes.Buffer
		if code := runAdmin(t.Context(), []string{sub, "--help"}, nil, &help, io.Discard); code != 0 || !strings.Contains(help.String(), "iori admin "+sub) {
			t.Errorf("missing %s command", sub)
		}
	}
}

func TestAdminPutCreatesOnlyPrivateNewFiles(t *testing.T) {
	dir := protectedFixtureDir(t)
	path := filepath.Join(dir, "spec.json")
	for i := 0; i < 2; i++ {
		input := strings.NewReader("{\n}\n.\nexit\n")
		reader := bufio.NewReader(input)
		err := adminPut(t.Context(), input, reader, path, io.Discard)
		if (i == 0) != (err == nil) {
			t.Fatalf("unexpected file creation status on attempt %d", i)
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != "{\n}\n" {
			t.Error("incorrect file body")
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
			t.Error("file is not private")
		}
		if next, err := reader.ReadString('\n'); err != nil || next != "exit\n" {
			t.Error("input following the file was lost")
		}
	}
}

func TestAdminPutRequiresWholeTerminatorAndPrivateLine(t *testing.T) {
	path := filepath.Join(protectedFixtureDir(t), "spec.json")
	// The first dot starts a new buffer, but belongs to the preceding line.
	data := strings.Repeat("x", 16) + ".\nexit\n"
	input := strings.NewReader(data + ".\r\nhelp\n")
	reader := bufio.NewReaderSize(input, 16)
	var frames []string
	ctx := context.WithValue(t.Context(), adminConsoleInputKey{}, func(mode string) error {
		frames = append(frames, mode)
		return nil
	})
	if err := adminPut(ctx, input, reader, path, io.Discard); err != nil {
		t.Fatal(err)
	}
	if len(frames) != 3 || strings.Join(frames, "") != strings.Repeat(adminConsolePrivateFrame, 3) {
		t.Fatal("expected exactly one private input request per physical line")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != data {
		t.Fatal("a buffer boundary ended private input before the terminator")
	}
	if line, err := reader.ReadString('\n'); err != nil || line != "help\n" {
		t.Fatal("did not resume at the first command after the terminator")
	}
}

func TestAdminConsoleDispatchesImageImport(t *testing.T) {
	for _, variable := range []string{"IORI_TOKEN_FILE", vaultTokenFileEnv, vaultAudienceEnv, vaultClientIDEnv} {
		t.Setenv(variable, "")
		if err := os.Unsetenv(variable); err != nil {
			t.Fatal(err)
		}
	}
	var out, diagnostics bytes.Buffer
	input := strings.NewReader("image import --app malformed --source " + fixtureImportSource + "\nexit\n")
	code := adminSession(t.Context(), protectedFixtureDir(t), profile{}, input, &out, &diagnostics)
	if code != 2 || out.Len() != 0 || !strings.Contains(diagnostics.String(), "image import requires --app") {
		t.Fatal("the admin console did not dispatch image import to the common command parser")
	}
}

func TestAttachedAdminConsoleOnlyAllowsAuditListWithInstalledProfile(t *testing.T) {
	for _, variable := range []string{"IORI_TOKEN_FILE", vaultTokenFileEnv, vaultAudienceEnv, vaultClientIDEnv} {
		t.Setenv(variable, "")
		if err := os.Unsetenv(variable); err != nil {
			t.Fatal(err)
		}
	}
	root := protectedFixtureDir(t)
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, root)
	input := strings.NewReader("iori get --help\niori get projects --profile another\naudit list --help\naudit list --env " + auditTestEnv +
		" --profile another\nevents --env " + auditTestEnv + " --profile another\n" +
		"create app --project " + reservationProject + " --profile another\n" +
		"create env --app " + reservationApp + " --intent-file /outside-session\n" +
		"audit delete --env " + auditTestEnv + "\nexit\n")
	var output, diagnostics bytes.Buffer
	code := adminSession(ctx, root, profile{}, input, &output, &diagnostics)
	if code != 2 || !strings.Contains(output.String(), "get projects") || strings.Contains(output.String(), "iori get") ||
		!strings.Contains(output.String(), "audit list --env ID") || strings.Contains(output.String(), "iori audit list") ||
		strings.Count(diagnostics.String(), "The attached console uses the installed Iori profile.") != 4 ||
		!strings.Contains(diagnostics.String(), "The attached console uses files in the current session only.") ||
		!strings.Contains(diagnostics.String(), "Use audit list --env ID.") {
		t.Fatalf("unexpected audit console result %d, stdout %q, stderr %q", code, &output, &diagnostics)
	}
}

func TestConsoleVersionIsTheInstalledClient(t *testing.T) {
	for _, key := range []string{"IORI_TOKEN_FILE", vaultTokenFileEnv, vaultAudienceEnv, vaultClientIDEnv} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	root := protectedFixtureDir(t)
	for _, ctx := range []context.Context{t.Context(), context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, root)} {
		var out, diag bytes.Buffer
		input := strings.NewReader("version\niori version --client -o json\nexit\n")
		if code := adminSession(ctx, root, profile{}, input, &out, &diag); code != 0 ||
			!strings.Contains(out.String(), "Iori client: "+clientRevision) ||
			!strings.Contains(out.String(), `"gitCommit":"`+clientRevision+`"`) {
			t.Fatalf("code %d output %q error %q", code, &out, &diag)
		}
	}
}

func TestAdminConsoleGetResourceHelp(t *testing.T) {
	for _, key := range []string{"IORI_TOKEN_FILE", vaultTokenFileEnv, vaultAudienceEnv, vaultClientIDEnv} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	root := protectedFixtureDir(t)
	if err := prepareAdminWorkspace(root); err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []context.Context{t.Context(), context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, root)} {
		for _, tc := range []struct{ line, want string }{
			{"iori get grants --help", "get grant/BINDING_ID --project PROJECT_ID"},
			{"get member --help", "get member/USER_ID --account ACCOUNT_ID"},
			{"help get revisions", "get revision/N --env ENV_ID"},
			{"get assignment -h", "get assignment/ENV_ID"},
			{"iori get environments -h", "get envs --app APP_ID"},
			{"iori events --help", "events --for env/ENV_ID"},
			{"help events", "events --for env/ENV_ID"},
		} {
			var out, diag bytes.Buffer
			code := adminSession(ctx, filepath.Join(root, "private"), profile{}, strings.NewReader(tc.line+"\nexit\n"), &out, &diag)
			if code != 0 || !strings.Contains(out.String(), "\n  "+tc.want+"\n") ||
				!strings.Contains(out.String(), "The console uses its installed profile.") ||
				strings.Contains(out.String(), "iori get") || strings.Contains(out.String(), "--profile") ||
				strings.Contains(out.String(), "get accounts") || strings.Contains(out.String(), "admin attach") {
				t.Errorf("%q exited %d, stdout %q, stderr %q", tc.line, code, &out, &diag)
			}
		}
	}
}

func TestAttachedAdminConsoleAuthHelpUsesInstalledLoginSettings(t *testing.T) {
	for _, key := range []string{"IORI_TOKEN_FILE", vaultTokenFileEnv, vaultAudienceEnv, vaultClientIDEnv} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	root := protectedFixtureDir(t)
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, root)
	ctx = context.WithValue(ctx, reservationGuidanceKey{}, true)
	for _, line := range []string{"help", "help auth", "help auth login", "auth login --help"} {
		t.Run(line, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			exit := adminSession(ctx, root, profile{}, strings.NewReader(line+"\nexit\n"), &out, &diagnostics)
			help := out.String()
			if exit != 0 || !strings.Contains(help, "  auth login [--vault | --registration] [--acr ACR]\n") ||
				strings.Contains(help, "--profile") || strings.Contains(help, "--no-browser") || strings.Contains(help, "--callback-port") {
				t.Fatalf("incorrect attached help, exit %d, stdout %q, stderr %q", exit, help, &diagnostics)
			}
			if line != "help" && (!strings.Contains(help, "installed Iori profile and loopback callback port 48123") ||
				!strings.Contains(help, "auth login --registration --acr 2") || !strings.Contains(help, "auth login --vault --acr 2")) {
				t.Fatalf("attached login help omitted a setting or documented command: %q", help)
			}
		})
	}
	var external bytes.Buffer
	if exit := run(t.Context(), []string{"auth", "login", "--help"}, &external, io.Discard); exit != 0 ||
		!strings.Contains(external.String(), "--profile NAME") || !strings.Contains(external.String(), "--no-browser [--callback-port PORT]") {
		t.Fatalf("local login help lost its profile or callback flags: %q", &external)
	}
}

func TestAttachedAdminConsoleLogsHelpAndProfile(t *testing.T) {
	for _, key := range []string{"IORI_TOKEN_FILE", vaultTokenFileEnv, vaultAudienceEnv, vaultClientIDEnv} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	root := protectedFixtureDir(t)
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, root)
	input := strings.NewReader("help logs\niori logs env/" + logEnvironment +
		" --help\nlogs db --help\nlogs env/" + logEnvironment +
		" --profile another\nlogs build --env " + logEnvironment + " --profile another\nexit\n")
	var out, diagnostics bytes.Buffer
	if code := adminSession(ctx, root, profile{}, input, &out, &diagnostics); code != 2 ||
		!strings.Contains(out.String(), "  logs env/ID --source ingress --limit 20\n") ||
		!strings.Contains(out.String(), "  logs db --env ID --database orders -o json\n") ||
		strings.Contains(out.String(), "iori logs") || strings.Contains(out.String(), "--profile") ||
		strings.Count(out.String(), "The console uses its installed profile.") != 3 ||
		strings.Count(diagnostics.String(), "The attached console uses the installed Iori profile.") != 2 {
		t.Fatalf("unexpected logs console exit %d, stdout %q, stderr %q", code, &out, &diagnostics)
	}
}
