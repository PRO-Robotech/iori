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
)

func TestCompiledCLILoginThroughPortal(t *testing.T) {
	binary := os.Getenv("IORI_CLI_BIN")
	if binary == "" {
		t.Skip("set IORI_CLI_BIN to the compiled Iori CLI")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("IORI_CLI_BIN must be absolute")
	}
	var expectedToken atomic.Pointer[string]
	var authorized atomic.Int32
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := expectedToken.Load()
		if token == nil || r.Header.Get("Authorization") != "Bearer "+*token ||
			r.Method != http.MethodGet || r.URL.RequestURI() != "/iori/v1/applications?projectId=bridge-project" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		authorized.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"applications":[]}`))
	}))
	t.Cleanup(api.Close)
	const issuer = "https://kaname.portal.test"
	const audience = "iori-auth-fixture"
	expires := time.Now().UTC().Truncate(time.Second).Add(4 * time.Minute)
	token, key := signPortalFixture(t, issuer, audience, expires)
	expectedToken.Store(&token)
	backend := newBridgeBackend(token, expires)
	backend.grant.Identity.Audience = audience
	b := newHTTPBridge(t, api.URL, backend)
	dir := cliFixtureDirectory(t, b, api, key, issuer, audience)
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
	if err != nil || authorized.Load() != 1 || !bytes.Contains(out, []byte(`"applications"`)) || bytes.Contains(out, []byte(token)) {
		t.Fatal("a new CLI process did not use the saved original human credential")
	}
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

func cliFixtureDirectory(t *testing.T, b httpBridge, api *httptest.Server, key []byte, issuer, audience string) string {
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
	write("ca.pem", append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.server.Certificate().Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw})...))
	data, err := json.Marshal(map[string]any{
		"apiUrl": api.URL, "portalUrl": b.server.URL, "issuer": issuer, "audience": audience, "portalClientId": httpFixtureID, "caFile": "ca.pem",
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
