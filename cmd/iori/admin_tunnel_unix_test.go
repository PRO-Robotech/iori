//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const adminTunnelTestWorker = "IORI_ADMIN_TUNNEL_TEST_WORKER"

func TestAdminTunnelWorkerSubprocess(t *testing.T) {
	if os.Getenv(adminTunnelTestWorker) != "enabled" {
		return
	}
	input := bufio.NewReaderSize(os.Stdin, adminTunnelCommandLimit)
	command, header, ok := readAdminTunnelCommand(input)
	if !ok {
		os.Exit(2)
	}
	if command.email != "" {
		os.Exit(runAdminTunnelWorker(context.Background(), io.MultiReader(bytes.NewReader(header), input), os.Stdout, os.Stderr))
	}
	workspace, err := os.Getwd()
	if err != nil {
		os.Exit(3)
	}
	ctx := context.WithValue(context.Background(), adminTunnelWorkspaceKey{}, workspace)
	os.Exit(adminSession(ctx, workspace, profile{}, input, os.Stdout, os.Stderr))
}

func TestAdminTunnelRegistersOverAPipeThenStartsCleanConsole(t *testing.T) {
	const privateFile = "synthetic private value"
	var requests atomic.Int32
	server := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]string{"csrfToken": registerTestCSRF})
			return
		}
		var fields map[string]string
		if err := json.NewDecoder(r.Body).Decode(&fields); err != nil {
			t.Error("registration body is malformed")
		}
		switch r.URL.Path {
		case "/iam/v1/auth/register":
			if fields["password"] != registerTestPassword || fields["email"] != registerTestEmail {
				t.Error("registration credentials changed in transit")
			}
			_, _ = io.WriteString(w, `{"session":{"emailVerified":false}}`)
		case "/iam/v1/auth/verify-email/confirm":
			if fields["code"] != registerTestCode {
				t.Error("verification code changed in transit")
			}
			_, _ = io.WriteString(w, `{"session":{"emailVerified":true}}`)
		default:
			t.Error("unexpected registration request")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	setAdminRegistrationTestConfig(t, server.URL, server.Certificate().Raw)
	t.Setenv("IORI_TOKEN_FILE", "inherited-token-file")
	t.Setenv(vaultTokenFileEnv, "inherited-vault-file")
	t.Setenv("IORI_PROFILE", "inherited-profile")
	t.Setenv("GODEBUG", "http2debug=2")
	root, port := startAdminTunnelFixture(t, 10*time.Second)

	var output, diagnostics bytes.Buffer
	args := []string{"--port", port, "register", "--email", registerTestEmail}
	input := strings.NewReader(registerTestPassword + "\n" + registerTestCode + "\n")
	if exit := runAdminAttach(t.Context(), args, input, &output, &diagnostics); exit != 0 || requests.Load() != 4 ||
		!strings.Contains(output.String(), "Email verified") || diagnostics.Len() != 0 {
		t.Fatalf("registration through the attached stream returned exit %d and %d requests", exit, requests.Load())
	}
	assertAdminRegistrationSecretsRedacted(t, &output, &diagnostics)
	waitAdminTunnelWorkspaceClean(t, root)

	output.Reset()
	diagnostics.Reset()
	args = []string{"--port", port, "console"}
	input = strings.NewReader("put values.json\n" + privateFile + "\n.\nhelp\nexit\n")
	if exit := runAdminAttach(t.Context(), args, input, &output, &diagnostics); exit != 0 ||
		!strings.Contains(output.String(), "Enter file contents") || !strings.Contains(output.String(), adminProjectUsage) ||
		strings.Contains(output.String(), privateFile) || diagnostics.Len() != 0 {
		t.Fatalf("console did not accept prepared input in the attached stream, exit %d", exit)
	}
	waitAdminTunnelWorkspaceClean(t, root)
}

func TestAdminTunnelRejectsConcurrentSessionAndCleansUpDisconnect(t *testing.T) {
	root, port := startAdminTunnelFixture(t, 10*time.Second)
	conn := startAdminTunnelConsole(t, port)
	defer conn.Close()

	var output, diagnostics bytes.Buffer
	args := []string{"--port", port, "console"}
	if exit := runAdminAttach(t.Context(), args, strings.NewReader("exit\n"), &output, &diagnostics); exit == 0 {
		t.Fatal("concurrent console was accepted")
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 1 {
		t.Fatal("active connection does not own exactly one private workspace")
	}
	_ = conn.Close()
	waitAdminTunnelWorkspaceClean(t, root)
	output.Reset()
	diagnostics.Reset()
	if exit := runAdminAttach(t.Context(), args, strings.NewReader("exit\n"), &output, &diagnostics); exit != 0 {
		t.Fatalf("console did not accept a fresh attachment, exit %d", exit)
	}
}

func TestAdminTunnelTimeoutErasesSessionAndRejectsOperatorCommand(t *testing.T) {
	root, port := startAdminTunnelFixture(t, 500*time.Millisecond)
	conn := startAdminTunnelConsole(t, port)
	defer conn.Close()
	if _, err := io.Copy(io.Discard, conn); err != nil {
		t.Fatal("session did not close at its deadline")
	}
	waitAdminTunnelWorkspaceClean(t, root)

	conn, err := net.Dial("tcp4", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "vault-intent close --credentials-stdin\n"); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	exit, err := readAdminTunnelOutput(conn, &output)
	if err != nil || exit != 2 || !strings.Contains(output.String(), "Invalid Iori admin tunnel command") {
		t.Fatal("tunnel failed to reject an operator command at the handshake")
	}
	waitAdminTunnelWorkspaceClean(t, root)
}

func TestAdminTunnelConsoleCannotAccessExternalPaths(t *testing.T) {
	root, port := startAdminTunnelFixture(t, 8*time.Second)
	var output, diagnostics bytes.Buffer
	commands := strings.Join([]string{
		"spec validate --env " + reservationEnv + " --spec /etc/secret.json",
		"secret create --env " + reservationEnv + " --values-file ../value.json",
		"auth login --profile another",
		"auth login --no-browser --callback-port 49152",
		"admin vault-intent close",
		"exit",
	}, "\n") + "\n"
	exit := runAdminAttach(t.Context(), []string{"--port", port, "console"}, strings.NewReader(commands), &output, &diagnostics)
	if exit != 2 || strings.Count(output.String(), "files in the current session only") != 2 ||
		!strings.Contains(output.String(), "uses the installed Iori profile") ||
		!strings.Contains(output.String(), "requires loopback callback port 48123") ||
		!strings.Contains(output.String(), "Unknown console command") {
		t.Fatal("attached console accepted a filesystem escape or an operator command")
	}
	waitAdminTunnelWorkspaceClean(t, root)
}

func startAdminTunnelFixture(t *testing.T, timeout time.Duration) (root, port string) {
	t.Helper()
	root = protectedFixtureDir(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() {
		result <- serveAdminTunnel(ctx, listener, root, timeout, func(childCtx context.Context, workspace string) *exec.Cmd {
			child := exec.CommandContext(childCtx, os.Args[0], "-test.run=^TestAdminTunnelWorkerSubprocess$")
			child.Dir = workspace
			child.Env = append(adminTunnelEnvironment(workspace), adminTunnelTestWorker+"=enabled")
			return child
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-result:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("admin tunnel did not stop")
		}
	})
	return root, strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
}

func startAdminTunnelConsole(t *testing.T, port string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp4", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "console\n"); err != nil {
		t.Fatal(err)
	}
	prompt, err := bufio.NewReader(conn).ReadString('>')
	if err != nil || !strings.Contains(prompt, "iori>") {
		t.Fatal("console never became ready")
	}
	return conn
}

func waitAdminTunnelWorkspaceClean(t *testing.T, root string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		entries, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the private tunnel workspace outlived the session")
}
