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
	"path/filepath"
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
	if !command.isConsole() {
		os.Exit(runAdminTunnelWorker(context.Background(), io.MultiReader(bytes.NewReader(header), input), os.Stdout, os.Stderr))
	}
	workspace, err := os.Getwd()
	if err != nil {
		os.Exit(3)
	}
	ctx := context.WithValue(context.Background(), adminTunnelWorkspaceKey{}, workspace)
	ctx, stdout, stderr := adminConsoleTunnelOutput(ctx, command, os.Stdout, os.Stderr)
	os.Exit(adminSession(ctx, workspace, profile{}, input, stdout, stderr))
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
	t.Setenv("IORI_ADMIN_MAILBOX_ORIGIN", adminTestMailboxOrigin)
	t.Setenv("IORI_ADMIN_MAILBOX_CA_FILE", adminTestMailboxCAFile)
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
	input = strings.NewReader("put values.json\n" + privateFile + "\n.\n" +
		"put values.json\nexit\n" + privateFile + "\n.\nput next.json\n.\r\n" +
		"put next.json\n" + privateFile + "\n.\nhelp\nexit\n")
	if exit := runAdminAttach(t.Context(), args, input, &output, &diagnostics); exit != 0 ||
		strings.Count(output.String(), "Enter file contents") != 4 || !strings.Contains(output.String(), adminProjectUsage) ||
		!strings.Contains(output.String(), "existing file was kept") || !strings.Contains(output.String(), "No file created") ||
		strings.Contains(output.String(), privateFile) || diagnostics.Len() != 0 {
		t.Fatalf("console did not accept prepared input in the attached stream, exit %d", exit)
	}
	waitAdminTunnelWorkspaceClean(t, root)
}

func TestAdminTunnelTestMailboxCommandHasNoRecipient(t *testing.T) {
	const header = "register --test-mailbox\n"
	input := bufio.NewReader(strings.NewReader(header + registerTestPassword + "\n"))
	command, raw, ok := readAdminTunnelCommand(input)
	if !ok || !command.testMailbox || command.email != "" || string(raw) != header || command.line() != header {
		t.Fatal("test mailbox did not have its own tunnel command")
	}
	if password, err := input.ReadString('\n'); err != nil || password != registerTestPassword+"\n" {
		t.Fatal("the protected input was not separate from the tunnel command")
	}
	for _, line := range []string{
		"register  --test-mailbox\n",
		"register --test-mailbox\r\n",
		"register --test-mailbox \n",
		"register --test-mailbox=" + registerTestEmail + "\n",
		"register --test-mailbox --email " + registerTestEmail + "\n",
		"register --email " + registerTestEmail + " --test-mailbox\n",
	} {
		if _, _, ok := readAdminTunnelCommand(bufio.NewReader(strings.NewReader(line))); ok {
			t.Fatal("the tunnel accepted an alternate test mailbox command or a caller-selected recipient")
		}
	}
	if exit := runAdminRegister(t.Context(), []string{"--test-mailbox"}, nil, io.Discard, io.Discard); exit != 2 {
		t.Fatal("test mailbox registration was exposed outside the attached tunnel")
	}
}

func TestAdminTunnelAuthAllowsOnlyPublicFormsAndKeepsValuesOutOfHandshake(t *testing.T) {
	for _, header := range []string{
		"auth register\n", "auth verify-email --resend -o json\n",
		"auth recover\n", "auth recover --complete -o json\n",
	} {
		input := bufio.NewReader(strings.NewReader(header + registerTestEmail + "\n"))
		cmd, raw, ok := readAdminTunnelCommand(input)
		if !ok || cmd.isConsole() || cmd.auth.profile != "default" || cmd.auth.selfService.email != "" ||
			!cmd.auth.selfService.attached || string(raw) != header || cmd.line() != header {
			t.Fatal("protected authentication did not use the one-shot handshake")
		}
		value, err := input.ReadString('\n')
		if err != nil || value != registerTestEmail+"\n" {
			t.Fatal("private input did not stay outside the command frame")
		}
	}
	for _, header := range []string{
		"auth login\n", "auth register --profile default\n", "auth register --profile alternate\n",
		"auth register --email " + registerTestEmail + "\n", "auth register --password " + registerTestPassword + "\n",
		"auth register --test-mailbox\n", "auth recover --complete --complete\n", "auth recover --resend\n",
		"auth verify-email --complete\n", "auth recover --ca-file /etc/ca.pem\n", "auth  recover\n",
		"auth recover --complete\r\n", "auth recover --output yaml\n",
	} {
		if _, _, ok := readAdminTunnelCommand(bufio.NewReader(strings.NewReader(header))); ok {
			t.Fatal("the service accepted a noncanonical command, explicit trust material or private value")
		}
	}
}

func TestAdminTunnelAuthUsesTheInstalledHTTPSProfileAfterARefusal(t *testing.T) {
	var requests atomic.Int32
	server := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		step := requests.Add(1)
		if r.Header.Get("Authorization") != "" || r.TLS == nil || r.Header.Get("Cache-Control") != "no-store" {
			t.Error("the authentication session was not restricted to HTTPS and cookies")
		}
		w.Header().Set("Content-Type", "application/json")
		switch step {
		case 1, 3:
			want := "login"
			if step == 3 {
				want = "recovery-complete"
			}
			if r.Method != http.MethodGet || r.URL.String() != "/iam/v1/auth/csrf?form="+want || len(r.Cookies()) != 0 {
				t.Error("the authentication command carried state from another connection or used the wrong form")
			}
			setAdminRegistrationTestCookie(w, "kaname_form", registerTestCSRF)
			_ = json.NewEncoder(w).Encode(map[string]string{"csrfToken": registerTestCSRF})
		case 2, 4:
			if r.Method != http.MethodPost || r.Header.Get("Origin") != "https://"+r.Host ||
				adminRegistrationTestCookie(r, "kaname_form") != registerTestCSRF {
				t.Error("the command did not use the installed origin and fresh form cookie")
			}
			var form map[string]string
			if err := json.NewDecoder(r.Body).Decode(&form); err != nil ||
				form["email"] != registerTestEmail || form["csrfToken"] != registerTestCSRF {
				t.Error("the command did not submit the expected protected form")
			}
			if step == 2 {
				if r.URL.Path != "/iam/v1/auth/login" || form["password"] != registerTestPassword {
					t.Error("unexpected authentication form before refusal")
				}
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, registerTestLeak)
				return
			}
			if r.URL.Path != "/iam/v1/auth/recovery/complete" ||
				form["code"] != registerTestCode || form["newPassword"] != registerTestPassword {
				t.Error("unexpected recovery completion form")
			}
			_, _ = io.WriteString(w, `{"session":{"emailVerified":true}}`)
		default:
			t.Error("unexpected Kaname request")
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	setAdminRegistrationTestConfig(t, server.URL, server.Certificate().Raw)
	t.Setenv("IORI_PROFILE", "other-profile")
	t.Setenv("IORI_TOKEN_FILE", "external-token")
	t.Setenv("XDG_CONFIG_HOME", "external-config")
	t.Setenv("XDG_STATE_HOME", "external-state")
	t.Setenv("GODEBUG", "http2debug=2")
	root, port := startAdminTunnelFixture(t, 10*time.Second)
	prefix := []string{"--port", port, "auth"}
	for _, tc := range []struct {
		args        []string
		input, want string
		exit        int
	}{
		{[]string{"verify-email"}, registerTestEmail + "\n" + registerTestPassword + "\n",
			"Kaname rejected the request (HTTP 401)", 10},
		{[]string{"recover", "--complete", "-o", "json"},
			strings.Join([]string{registerTestEmail, registerTestCode, registerTestPassword, registerTestPassword, ""}, "\n"),
			`"status":"recovered"`, 0},
	} {
		var out, diag bytes.Buffer
		args := append(append([]string(nil), prefix...), tc.args...)
		if exit := runAdminAttach(t.Context(), args, strings.NewReader(tc.input), &out, &diag); exit != tc.exit ||
			!strings.Contains(out.String(), tc.want) || diag.Len() != 0 ||
			!strings.Contains(out.String(), "iori admin attach --port PORT") {
			t.Fatalf("attached auth returned exit %d for %s", exit, tc.args[0])
		}
		assertAdminRegistrationSecretsRedacted(t, &out, &diag)
		if strings.Contains(out.String(), registerTestEmail) {
			t.Fatal("one-shot authentication exposed the submitted address")
		}
		waitAdminTunnelWorkspaceClean(t, root)
	}
	t.Setenv("IORI_ADMIN_KANAME_ORIGIN", server.URL+"/")
	var out, diag bytes.Buffer
	if exit := runAdminAttach(t.Context(), append(prefix, "recover"), strings.NewReader(registerTestEmail+"\n"), &out, &diag); exit != 2 ||
		!strings.Contains(out.String(), "must specify a public Kaname HTTPS issuer") || diag.Len() != 0 {
		t.Fatal("one-shot authentication accepted a noncanonical installed issuer")
	}
	waitAdminTunnelWorkspaceClean(t, root)
	if requests.Load() != 4 {
		t.Fatal("unexpected number of Kaname exchanges")
	}
}

func TestAdminTunnelTestMailboxRequiresExactKindProfile(t *testing.T) {
	profile := map[string]string{
		"IORI_ADMIN_MAILBOX_ORIGIN":  adminTestMailboxOrigin,
		"IORI_ADMIN_MAILBOX_CA_FILE": adminTestMailboxCAFile,
		"IORI_ADMIN_KANAME_ORIGIN":   adminTestMailboxKanameOrigin,
	}
	for name, value := range profile {
		t.Setenv(name, value)
	}
	for name, value := range profile {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value+"/")
			var stdout, stderr bytes.Buffer
			input := io.MultiReader(strings.NewReader("register --test-mailbox\n"), checkingAdminRegistrationInput{
				reader: strings.NewReader(registerTestPassword + "\n"),
				check:  func() { t.Error("worker read a password with a different profile") },
			})
			if exit := runAdminTunnelWorker(t.Context(), input, &stdout, &stderr); exit != 2 || stdout.Len() != 0 ||
				!strings.Contains(stderr.String(), "available only on the configured Kind stand") {
				t.Fatal("worker accepted a different Kind profile")
			}
			assertAdminRegistrationSecretsRedacted(t, &stdout, &stderr)
		})
	}
	t.Setenv("IORI_ADMIN_MAILBOX_CA_FILE", "")
	root, port := startAdminTunnelFixture(t, 10*time.Second)
	var stdout, stderr bytes.Buffer
	input, closeInput := io.Pipe()
	defer input.Close()
	defer closeInput.Close()
	args := []string{"--port", port, "register", "--test-mailbox"}
	if exit := runAdminAttach(t.Context(), args, input, &stdout, &stderr); exit != 2 ||
		!strings.Contains(stdout.String(), "available only on the configured Kind stand") {
		t.Fatalf("attached worker did not reject missing Kind configuration, exit %d", exit)
	}
	assertAdminRegistrationSecretsRedacted(t, &stdout, &stderr)
	waitAdminTunnelWorkspaceClean(t, root)
}

func TestAdminTunnelRejectsConcurrentSessionAndCleansUpDisconnect(t *testing.T) {
	completed := make(chan adminTunnelTestSession, 1)
	root, port := startAdminTunnelFixtureWithCompletion(t, 10*time.Second, completed)
	conn, _ := startAdminTunnelConsole(t, port, 5*time.Second)

	concurrent := dialAdminTunnelFixture(t, port)
	var output bytes.Buffer
	exit, err := readAdminTunnelOutput(concurrent, &output)
	if err != nil || exit != 3 || !strings.Contains(output.String(), "already has an active session") {
		t.Fatalf("concurrent console did not receive the busy response, exit %d, error %v", exit, err)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 1 {
		t.Fatal("active connection does not own exactly one private workspace")
	}
	_ = conn.Close()
	session := waitAdminTunnelTestSession(t, root, completed)
	session.requireWorkerWaited(t)
	if err := session.ctx.Err(); err != context.Canceled {
		t.Fatalf("worker context ended with %v, want cancellation on disconnect", err)
	}
	assertFreshAdminTunnelConsole(t, port)
}

func TestAdminTunnelTimeoutErasesSession(t *testing.T) {
	completed := make(chan adminTunnelTestSession, 1)
	root, port := startAdminTunnelFixtureWithCompletion(t, 3*time.Second, completed)
	conn, input := startAdminTunnelConsole(t, port, 2*time.Second)
	const contents = "synthetic session data\n"
	if _, err := io.WriteString(conn, "put marker.txt\n"+contents+".\n"); err != nil {
		t.Fatal(err)
	}
	readAdminTunnelPrompt(t, input)
	markers, err := filepath.Glob(filepath.Join(root, "tunnel-*", "session-*", "marker.txt"))
	if err != nil || len(markers) != 1 {
		t.Fatalf("console did not create exactly one private marker, found %d, error %v", len(markers), err)
	}
	if data, err := os.ReadFile(markers[0]); err != nil || string(data) != contents {
		t.Fatalf("console did not write the private marker, error %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, conn); err != nil {
		t.Fatalf("session did not close at its deadline: %v", err)
	}
	session := waitAdminTunnelTestSession(t, root, completed)
	session.requireWorkerWaited(t)
	if err := session.ctx.Err(); err != context.DeadlineExceeded {
		t.Fatalf("worker context ended with %v, want deadline exceeded", err)
	}
	assertFreshAdminTunnelConsole(t, port)
}

func TestAdminTunnelRejectsOperatorCommand(t *testing.T) {
	completed := make(chan adminTunnelTestSession, 1)
	root, port := startAdminTunnelFixtureWithCompletion(t, 10*time.Second, completed)
	conn := dialAdminTunnelFixture(t, port)
	if _, err := io.WriteString(conn, "vault-intent close --credentials-stdin\n"); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	exit, err := readAdminTunnelOutput(conn, &output)
	if err != nil || exit != 2 || !strings.Contains(output.String(), "Invalid Iori admin tunnel command") {
		t.Fatal("tunnel failed to reject an operator command at the handshake")
	}
	if session := waitAdminTunnelTestSession(t, root, completed); session.child != nil {
		t.Fatal("operator command reached the worker factory")
	}
}

func TestAdminTunnelConsoleCannotAccessExternalPaths(t *testing.T) {
	root, port := startAdminTunnelFixture(t, 8*time.Second)
	var output, diagnostics bytes.Buffer
	commands := strings.Join([]string{
		"spec validate --env " + reservationEnv + " --spec /etc/secret.json",
		"secret create --env " + reservationEnv + " --values-file ../value.json",
		"auth login --profile another",
		"auth login --no-browser --callback-port 49152",
		"auth login --callback-port 49152",
		"auth verify-email",
		"context use --profile another --account account/" + adminProjectAccount,
		"context current --file /etc/secret.json",
		"admin vault-intent close",
		"exit",
	}, "\n") + "\n"
	exit := runAdminAttach(t.Context(), []string{"--port", port, "console"}, strings.NewReader(commands), &output, &diagnostics)
	if exit != 2 || strings.Count(output.String(), "files in the current session only") != 2 ||
		!strings.Contains(output.String(), "uses the installed Iori profile. Omit --profile.") ||
		!strings.Contains(output.String(), "Exit the console, then run iori admin attach --port PORT auth verify-email") ||
		!strings.Contains(output.String(), "unknown flag. Use iori context current --help") ||
		strings.Count(output.String(), "requires loopback callback port 48123. Omit --callback-port") != 2 ||
		strings.Contains(output.String(), "requires --no-browser") ||
		!strings.Contains(output.String(), "Unknown console command") {
		t.Fatal("attached console accepted a filesystem escape or an operator command")
	}
	waitAdminTunnelWorkspaceClean(t, root)
}

func startAdminTunnelFixture(t *testing.T, timeout time.Duration) (root, port string) {
	t.Helper()
	return startAdminTunnelFixtureWithCompletion(t, timeout, nil)
}

type adminTunnelTestSession struct {
	ctx   context.Context
	child *exec.Cmd
}

func (session adminTunnelTestSession) requireWorkerWaited(t *testing.T) {
	t.Helper()
	if session.child == nil || session.child.ProcessState == nil {
		t.Fatal("session finished before waiting for its worker process")
	}
}

func startAdminTunnelFixtureWithCompletion(t *testing.T, timeout time.Duration, completed chan<- adminTunnelTestSession) (root, port string) {
	t.Helper()
	root = protectedFixtureDir(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() {
		result <- serveAdminTunnel(ctx, listener, func(ctx context.Context, conn net.Conn, release func()) {
			var session adminTunnelTestSession
			createWorker := func(childCtx context.Context, workspace string) *exec.Cmd {
				child := exec.CommandContext(childCtx, os.Args[0], "-test.run=^TestAdminTunnelWorkerSubprocess$")
				child.Dir = workspace
				child.Env = append(adminTunnelEnvironment(workspace), adminTunnelTestWorker+"=enabled")
				session = adminTunnelTestSession{ctx: childCtx, child: child}
				return child
			}
			if completed != nil {
				releaseSlot := release
				release = func() {
					releaseSlot()
					select {
					case completed <- session:
					case <-ctx.Done():
					}
				}
			}
			handleAdminTunnel(ctx, conn, root, timeout, createWorker, release)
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

func dialAdminTunnelFixture(t *testing.T, port string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp4", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn
}

func startAdminTunnelConsole(t *testing.T, port string, readyTimeout time.Duration) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn := dialAdminTunnelFixture(t, port)
	_ = conn.SetDeadline(time.Now().Add(readyTimeout))
	if _, err := io.WriteString(conn, "console\n"); err != nil {
		t.Fatal(err)
	}
	input := bufio.NewReader(conn)
	readAdminTunnelPrompt(t, input)
	return conn, input
}

func readAdminTunnelPrompt(t *testing.T, input *bufio.Reader) {
	t.Helper()
	prompt, err := input.ReadString('>')
	if err != nil || !strings.Contains(prompt, "iori>") {
		t.Fatalf("console prompt did not arrive, error %v", err)
	}
}

func waitAdminTunnelTestSession(t *testing.T, root string, completed <-chan adminTunnelTestSession) adminTunnelTestSession {
	t.Helper()
	select {
	case session := <-completed:
		if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
			t.Fatalf("private workspace remained after releasing the session, entries %d, error %v", len(entries), err)
		}
		return session
	case <-time.After(5 * time.Second):
		t.Fatal("admin tunnel did not release the session")
		return adminTunnelTestSession{}
	}
}

func assertFreshAdminTunnelConsole(t *testing.T, port string) {
	t.Helper()
	var output, diagnostics bytes.Buffer
	args := []string{"--port", port, "console"}
	if exit := runAdminAttach(t.Context(), args, strings.NewReader("exit\n"), &output, &diagnostics); exit != 0 ||
		!strings.Contains(output.String(), "iori>") {
		t.Fatalf("console did not accept a fresh attachment, exit %d", exit)
	}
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
