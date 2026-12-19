//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

// A process can start successfully yet exit before auto-auth. Exercise the
// shipped HCL with the pinned CLI, an isolated home and a loopback issuer.
// No token is issued here. A failed login must leave the Agent listening.
func TestGatewayAgentStartsWithOnlyProjectedHome(t *testing.T) {
	binary := os.Getenv("IORI_TEST_OPENBAO_2_7_3")
	if binary == "" {
		t.Skip("set IORI_TEST_OPENBAO_2_7_3 to the pinned Linux amd64 executable")
	}
	file, err := os.Open(binary)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.New()
	_, err = io.Copy(hash, file)
	file.Close()
	if err != nil || hex.EncodeToString(hash.Sum(nil)) != "3bc86bbae4adaa1c79bb84670a09d4add3a4a4533d8f7eae95e23127a64a6ff8" {
		t.Fatal("OpenBao binary hash mismatch")
	}
	template, err := os.ReadFile("../../deploy/iori/templates/_bao-oauth.tpl")
	if err != nil {
		t.Fatal(err)
	}
	_, body, found := strings.Cut(string(template), "{{- define \"iori.apiBaoOAuthAgentHCL\" -}}")
	hcl, _, closed := strings.Cut(body, "{{- end -}}")
	if !found || !closed || strings.Contains(hcl, "{{") {
		t.Fatal("missing static gateway Agent configuration")
	}
	login := make(chan struct{}, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sys/health":
			_, _ = io.WriteString(w, `{"initialized":true,"sealed":false,"standby":false}`)
			return
		case r.Method == http.MethodPut && r.URL.Path == "/v1/auth/k8s-kind/login":
			select {
			case login <- struct{}{}:
			default:
			}
		default:
			t.Error("unexpected request before auto-auth")
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "{\"errors\":[\"not enrolled\"]}")
	}))
	defer server.Close()
	dir, err := os.MkdirTemp("", "iori-gw-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	home := filepath.Join(dir, "config")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "agent.sock")
	for old, value := range map[string]string{
		"https://openbao.prt-openbao.svc.cluster.local:8200": server.URL,
		"/etc/iori/bao-agent/ca.crt":                         filepath.Join(home, "ca.crt"),
		"/run/iori/bao-agent-auth/token":                     filepath.Join(dir, "token"),
		platformsecrets.OAuthEnrollmentAgentSocket:           socket,
		"socket_user = \"65532\"":                            "socket_user = " + strconv.Quote(strconv.Itoa(os.Getuid())),
		"socket_group = \"65532\"":                           "socket_group = " + strconv.Quote(strconv.Itoa(os.Getgid())),
	} {
		if strings.Count(hcl, old) != 1 {
			t.Fatal("unexpected gateway Agent binding")
		}
		hcl = strings.Replace(hcl, old, value, 1)
	}
	writeFile(t, home, "agent.hcl", []byte(hcl), 0o400)
	writeFile(t, home, "ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o400)
	writeFile(t, dir, "token", []byte(rand.Text()), 0o400)
	if err := os.Chmod(home, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(home, 0o700)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	cmd := gatewayAgentCommand(ctx)
	cmd.Path, cmd.Args[0] = binary, binary
	cmd.Args[2] = "-config=" + filepath.Join(home, "agent.hcl")
	for i, item := range cmd.Env {
		if item == "HOME=/etc/iori/bao-agent" {
			cmd.Env[i] = "HOME=" + home
		}
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	select {
	case <-done:
		t.Fatal("Agent exited before the first Kubernetes auth request")
	case <-ctx.Done():
		t.Fatal("Agent did not reach the loopback issuer")
	case <-login:
	}
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		t.Fatal("Agent did not open the private enrollment socket")
	}
	conn.Close()
}
