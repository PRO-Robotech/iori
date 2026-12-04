// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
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
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ioricred"
)

const (
	cliIssuer   = "https://kaname.invalid"
	cliAudience = "iori-fixture"
	cliKeyID    = "fixture-ed25519"
)

type cliHTTPSFixture struct {
	binary, directory, profileDir, token, tokenPath string
	verifier                                        *ioricred.Verifier
}

func authenticateCLIUser(verifier *ioricred.Verifier, bearer string) (access.Actor, error) {
	verified, err := verifier.Verify(bearer)
	if err != nil || verified.Credential.SubjectID != "user:dl01" || verified.Credential.ClientID != "dl01" || verified.ACR != "2" {
		return access.Actor{}, access.ErrUnauthenticated
	}
	return access.Actor{SubjectID: verified.Credential.SubjectID, ClientID: verified.Credential.ClientID,
		ExpiresAt: verified.ExpiresAt, Level: 2}, nil
}

func newCLIHTTPSFixture(t *testing.T, jti string) cliHTTPSFixture {
	t.Helper()
	binary := os.Getenv("IORI_CLI_BIN")
	if binary == "" {
		t.Skip("set IORI_CLI_BIN to the absolute path of the compiled Iori CLI")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("IORI_CLI_BIN must be absolute")
	}
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	profileDir := filepath.Join(directory, "iori", "profiles")
	if err := os.MkdirAll(profileDir, 0700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := filepath.Join(profileDir, "kaname.pem")
	writeCLIFixture(t, publicKey, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}))
	trust := ioricred.Config{Issuer: cliIssuer, Audience: cliAudience, PortalClientID: "dl01",
		Keys: []ioricred.KeyConfig{{ID: cliKeyID, Algorithm: "EdDSA", PEMFile: publicKey}}}
	verifier, err := ioricred.New(trust)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	claims, err := json.Marshal(map[string]any{
		"iss": cliIssuer, "aud": []string{cliAudience}, "sub": "dl01", "jti": jti,
		"iat": now - 5, "nbf": now - 5, "exp": now + 180,
		"kaname_principal_type": "user", "kaname_principal_id": "dl01", "client_id": "dl01", "acr": "2", "auth_time": now - 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	signed := encode(fmt.Appendf(nil, `{"typ":"at+jwt","alg":"EdDSA","kid":%q}`, cliKeyID)) + "." + encode(claims)
	token := signed + "." + encode(ed25519.Sign(private, []byte(signed)))
	tokenPath := filepath.Join(directory, "token")
	writeCLIFixture(t, tokenPath, []byte(token))
	return cliHTTPSFixture{binary: binary, directory: directory, profileDir: profileDir,
		token: token, tokenPath: tokenPath, verifier: verifier}
}

func (f cliHTTPSFixture) serve(t *testing.T, handler http.Handler) {
	t.Helper()
	api := httptest.NewTLSServer(handler)
	t.Cleanup(api.Close)
	writeCLIFixture(t, filepath.Join(f.profileDir, "api.pem"),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}))
	profile := fmt.Appendf(nil, `{"apiUrl":%q,"caFile":"api.pem","issuer":%q,"audience":%q,"portalClientId":"dl01",`+
		`"keys":[{"id":%q,"algorithm":"EdDSA","pemFile":"kaname.pem"}]}`, api.URL, cliIssuer, cliAudience, cliKeyID)
	writeCLIFixture(t, filepath.Join(f.profileDir, "fixture.json"), profile)
}

func (f cliHTTPSFixture) command(ctx context.Context, args ...string) *exec.Cmd {
	command := exec.CommandContext(ctx, f.binary, args...)
	command.Dir = f.directory
	command.Env = []string{"XDG_CONFIG_HOME=" + f.directory, "XDG_STATE_HOME=" + f.directory,
		"IORI_PROFILE=fixture", "IORI_TOKEN_FILE=" + f.tokenPath}
	return command
}

func writeCLIFixture(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}
