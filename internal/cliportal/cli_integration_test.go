//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
)

// ExerciseCompiledCLILogin shares the portal's private browser helpers with
// the external integration test, keeping Gateway out of the portal's imports.
func ExerciseCompiledCLILogin(t *testing.T, wrap func(string, *httptest.Server, access.Authority) http.Handler) {
	t.Helper()
	binary := os.Getenv("IORI_CLI_BIN")
	if binary == "" {
		t.Skip("set IORI_CLI_BIN to the compiled Iori CLI")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("IORI_CLI_BIN must be absolute")
	}
	const issuer = "https://kaname.portal.test"
	const audience = "iori-auth-fixture"
	expires := time.Now().UTC().Truncate(time.Second).Add(4 * time.Minute)
	token, key := signPortalFixture(t, issuer, audience, expires)
	backend := newBridgeBackend(token, expires)
	backend.grant.Identity.Audience = audience
	authority := &cliGatewayAuthority{identity: backend.grant.Identity, token: token}
	var calls atomic.Int32
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+token ||
			r.Method != http.MethodGet || r.URL.RequestURI() != "/iori/v1/applications?projectId=bridge-project" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"applications":[]}`))
	})
	b := newCLIGatewayBridge(t, backend, authority, api, wrap)
	dir := cliFixtureDirectory(t, b, key, issuer, audience)
	ctx, stop := context.WithTimeout(t.Context(), 20*time.Second)
	defer stop()
	command := exec.CommandContext(ctx, binary, "auth", "login", "--profile", "bridge", "--acr", "2", "--no-browser")
	command.Env = cliFixtureEnvironment(dir)
	stderr, err := command.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	command.Stdout = &stdout
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = command.Process.Kill()
		if command.ProcessState == nil {
			_ = command.Wait()
		}
	})
	lines := make(chan string, 16)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			select {
			case lines <- scanner.Text():
			case <-ctx.Done():
				return
			}
		}
	}()
	readLine := func() string {
		t.Helper()
		select {
		case line, open := <-lines:
			if open && !strings.Contains(line, token) {
				return line
			}
		case <-ctx.Done():
		}
		t.Fatal("CLI did not emit safe, bounded sign-in instructions")
		return ""
	}
	verification, ok := strings.CutPrefix(readLine(), "Open ")
	if !ok || !strings.HasPrefix(verification, b.server.URL+sessionsPath+"/") {
		t.Fatal("CLI did not emit a verification URL on the pinned portal")
	}
	code, ok := strings.CutPrefix(readLine(), "Confirm the browser sign-in with code ")
	if !ok || !strings.HasSuffix(code, ".") {
		t.Fatal("CLI did not emit a user confirmation code")
	}
	code = strings.TrimSuffix(code, ".")
	browser := b.finishBrowserOAuth(t, verification)
	if !strings.Contains(browser.page, ">"+code+"<") {
		t.Fatal("browser approval page and CLI disagree about the user code")
	}
	approved := b.approveBrowser(t, verification, browser.csrf, http.StatusSeeOther)
	loopback := approved.header.Get("Location")
	if !strings.HasPrefix(loopback, "http://127.0.0.1:") || strings.Contains(loopback, token) {
		t.Fatal("portal approval did not return the code to the literal CLI listener")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, loopback, nil)
	if err != nil {
		t.Fatal("invalid CLI loopback request")
	}
	response, err := b.browser.Do(request)
	if err != nil {
		t.Fatal("could not complete CLI loopback")
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("CLI loopback status %d", response.StatusCode)
	}
	for line := range lines {
		if strings.Contains(line, token) {
			t.Fatal("CLI leaked the access token")
		}
	}
	if err := command.Wait(); err != nil {
		t.Fatalf("CLI login failed: %v", err)
	}
	if !strings.Contains(stdout.String(), `"profile":"bridge"`) || strings.Contains(stdout.String(), token) {
		t.Fatal("CLI login result did not contain safe profile metadata")
	}
	credential := filepath.Join(dir, "state", "iori", "credentials", "bridge.token")
	if info, err := os.Stat(credential); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("CLI did not persist a protected profile credential")
	}
	read := exec.CommandContext(ctx, binary, "app", "list", "--project", "bridge-project")
	read.Env = cliFixtureEnvironment(dir)
	out, err := read.Output()
	if err != nil || calls.Load() != 1 || authority.grants.Load() != 1 || !bytes.Contains(out, []byte(`"applications"`)) || bytes.Contains(out, []byte(token)) {
		t.Fatal("a new CLI process did not use the saved original human credential")
	}
	// The same local profile must stop working when access is withdrawn.
	// A successful first request must never turn into a cached grant.
	authority.revoked.Store(true)
	for _, test := range []struct {
		visible bool
		code    int
	}{{true, 4}, {false, 5}} {
		authority.visible.Store(test.visible)
		checked := authority.visibilityChecks.Load()
		denied := exec.CommandContext(ctx, binary, "app", "list", "--project", "bridge-project")
		denied.Env = cliFixtureEnvironment(dir)
		result, err := denied.CombinedOutput()
		if err == nil || ctx.Err() != nil || denied.ProcessState == nil || denied.ProcessState.ExitCode() != test.code ||
			authority.visibilityChecks.Load() != checked+1 || calls.Load() != 1 ||
			bytes.Contains(result, []byte(token)) || bytes.Contains(result, []byte(`"applications"`)) {
			t.Fatalf("revoked profile did not preserve project visibility (visible=%v, want exit %d, got %v)", test.visible, test.code, err)
		}
	}
	authority.revoked.Store(false)
	restored := exec.CommandContext(ctx, binary, "app", "list", "--project", "bridge-project")
	restored.Env = cliFixtureEnvironment(dir)
	result, err := restored.CombinedOutput()
	if err != nil || calls.Load() != 2 || authority.grants.Load() != 2 ||
		!bytes.Contains(result, []byte(`"applications"`)) || bytes.Contains(result, []byte(token)) {
		t.Fatal("the saved CLI profile did not recover after access was restored")
	}
}

type cliGatewayAuthority struct {
	identity                 Identity
	token                    string
	revoked, visible         atomic.Bool
	grants, visibilityChecks atomic.Int32
}

func (a *cliGatewayAuthority) Authenticate(_ context.Context, token string) (access.Actor, error) {
	if token != a.token {
		return access.Actor{}, access.ErrUnauthenticated
	}
	return access.Actor{SubjectID: a.identity.SubjectID, ClientID: a.identity.ClientID, DirectAudience: a.identity.Audience, Level: 2, ExpiresAt: a.identity.ExpiresAt}, nil
}

func (a *cliGatewayAuthority) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	if access.TraceIDFromContext(ctx) == "" || actor.SubjectID != a.identity.SubjectID || actor.ClientID != a.identity.ClientID ||
		object != "project:bridge-project" || relation != "viewer" && relation != "v_get" {
		return false, access.ErrUnavailable
	}
	if relation == "v_get" {
		a.visibilityChecks.Add(1)
		return a.visible.Load(), nil
	}
	if a.revoked.Load() {
		return false, nil
	}
	a.grants.Add(1)
	return true, nil
}

// The public portal and the CLI point at the same gateway. Only the IAM
// responses and the application list are fixtures. The actual handler,
// gateway routing, authorization policy and browser exchange all run here.
func newCLIGatewayBridge(t *testing.T, backend *bridgeBackend, authority access.Authority, api http.Handler, wrap func(string, *httptest.Server, access.Authority) http.Handler) httpBridge {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	t.Cleanup(server.Close)
	primary := server.Listener.Addr().String()
	origin := "https://" + primary
	sessions, err := NewSessionStore(SessionConfig{PortalOrigin: origin, APIOrigins: []string{origin}, AllowedACRs: []string{"2"}})
	if err != nil {
		t.Fatal(err)
	}
	portal, err := NewHandler(origin, sessions, backend, origin, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(portal.CloseIdleConnections)
	mux := http.NewServeMux()
	mux.Handle("/iori/", api)
	mux.Handle("/", portal)
	worker := httptest.NewTLSServer(mux)
	t.Cleanup(worker.Close)
	server.Config.Handler = wrap(primary, worker, authority)
	return startHTTPBridge(t, server, origin, backend)
}

func signPortalFixture(t *testing.T, issuer, audience string, expires time.Time) (string, []byte) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-5 * time.Second).Unix()
	claims := fmt.Appendf(nil, `{"iss":%q,"aud":[%q],"sub":"cli-human","jti":"cli-portal-fixture",`+
		`"iat":%d,"nbf":%d,"exp":%d,"kaname_principal_type":"user","kaname_principal_id":"cli-human",`+
		`"client_id":%q,"acr":"2","auth_time":%d}`, issuer, audience, now, now, expires.Unix(), httpFixtureID, now)
	encode := base64.RawURLEncoding.EncodeToString
	signed := encode([]byte(`{"typ":"at+jwt","alg":"EdDSA","kid":"fixture"}`)) + "." + encode(claims)
	return signed + "." + encode(ed25519.Sign(private, []byte(signed))), key
}

func cliFixtureDirectory(t *testing.T, b httpBridge, key []byte, issuer, audience string) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	profiles := filepath.Join(dir, "config", "iori", "profiles")
	if err := os.MkdirAll(profiles, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(profiles, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("signer.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: key}))
	write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.server.Certificate().Raw}))
	data, err := json.Marshal(map[string]any{
		"apiUrl": b.api, "portalUrl": b.server.URL, "issuer": issuer, "audience": audience, "portalClientId": httpFixtureID, "caFile": "ca.pem",
		"keys": []map[string]string{{"id": "fixture", "algorithm": "EdDSA", "pemFile": "signer.pem"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	write("bridge.json", data)
	return dir
}

func cliFixtureEnvironment(dir string) []string {
	environment := []string{"IORI_PROFILE=bridge", "XDG_CONFIG_HOME=" + filepath.Join(dir, "config"), "XDG_STATE_HOME=" + filepath.Join(dir, "state")}
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "IORI_") && !strings.HasPrefix(entry, "XDG_CONFIG_HOME=") && !strings.HasPrefix(entry, "XDG_STATE_HOME=") {
			environment = append(environment, entry)
		}
	}
	return environment
}
