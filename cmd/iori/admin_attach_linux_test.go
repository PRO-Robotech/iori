// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAdminTunnelAttachHidesOnLocalTerminalAndRestoresEcho(t *testing.T) {
	t.Run("legacy registration", func(t *testing.T) {
		checkAdminAttachPrivateTerminal(t, []string{"register", "--email", registerTestEmail},
			"register --email "+registerTestEmail+"\n", []adminAttachTestPrompt{
				{"Kaname password needed", registerTestPassword},
				{"Kaname email code needed", registerTestCode},
			})
	})
	t.Run("recover password through the installed auth lane", func(t *testing.T) {
		checkAdminAttachPrivateTerminal(t, []string{"auth", "recover", "--complete"},
			"auth recover --complete\n", []adminAttachTestPrompt{
				{"Kaname email address", registerTestEmail},
				{"Code from the Kaname recovery email", registerTestCode},
				{"New Kaname password", registerTestPassword},
				{"Repeat the new Kaname password", registerTestPassword},
			})
	})
}

type adminAttachTestPrompt struct{ prompt, line string }

func checkAdminAttachPrivateTerminal(t *testing.T, args []string, header string, prompts []adminAttachTestPrompt) {
	t.Helper()
	master, terminal := openAdminRegistrationTestPTY(t)
	original := adminRegistrationTestTermios(t, terminal)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverDone := make(chan struct{})
	t.Cleanup(func() {
		_ = listener.Close()
		<-serverDone
	})
	go func() {
		defer close(serverDone)
		conn, err := listener.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		reader := bufio.NewReader(conn)
		command, err := reader.ReadString('\n')
		if err != nil || command != header {
			t.Error("the private input handshake is invalid")
			return
		}
		for _, step := range prompts {
			_, _ = io.WriteString(conn, step.prompt+"\n")
			line, err := reader.ReadString('\n')
			if err != nil || line != step.line+"\n" {
				t.Error("the protected terminal input did not reach the tunnel")
				return
			}
		}
		_, _ = io.WriteString(conn, "Private input complete\n")
		writeAdminTunnelExit(conn, 0)
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	finished := startAdminAttachTestPTY(t, ctx, cancel, append([]string{"--port", port}, args...), terminal, terminal)
	var transcript bytes.Buffer
	for _, step := range prompts {
		readAdminRegistrationTestPTY(t, master, &transcript, step.prompt)
		assertAdminRegistrationTestEchoDisabled(t, terminal)
		if _, err := io.WriteString(master, step.line+"\r"); err != nil {
			t.Fatal("could not supply terminal input")
		}
	}
	readAdminRegistrationTestPTY(t, master, &transcript, "Private input complete")
	select {
	case exit := <-finished:
		if exit != 0 {
			t.Fatalf("attach exited %d", exit)
		}
	case <-ctx.Done():
		t.Fatal("attach did not finish")
	}
	<-serverDone
	if after := adminRegistrationTestTermios(t, terminal); after != original {
		t.Fatal("attach did not restore the original terminal settings")
	}
	assertAdminRegistrationSecretsRedacted(t, &transcript, &bytes.Buffer{})
	if strings.Contains(transcript.String(), registerTestEmail) {
		t.Fatal("attach displayed a private email address")
	}
}

func startAdminAttachTestPTY(t *testing.T, ctx context.Context, cancel context.CancelFunc, args []string, terminal *os.File, stdout io.Writer) <-chan int {
	t.Helper()
	result, done := make(chan int, 1), make(chan struct{})
	go func() {
		defer close(done)
		result <- runAdminAttach(ctx, args, terminal, stdout, terminal)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return result
}

func TestAdminAttachConsoleTerminalEditsCommandsAndProtectsTypeahead(t *testing.T) {
	const (
		accountID    = "acc00000000000000001"
		userID       = "usr00000000000000001"
		bindingID    = "acb00000000000000001"
		badUser      = "usrzzzzzzzzzzzzzzzzl"
		badGrant     = "acbzzzzzzzzzzzzzzzzl"
		badRole      = "iam.project.viewer"
		projectID    = "prj0123456789abcdefg"
		appID        = "iap-0123456789abcdefg"
		envID        = "ien-0123456789abcdefg"
		controllerID = "sva00000000000000001"
		operation    = "ior0123456789abcdefg"
		address      = "synthetic-private@example.test"
		cursor       = "private-page-cursor"
		password     = "synthetic-file-value"
		intent       = "private-assignment.json"
		queuedID     = "prj00000000000000001"
		pastedEnv    = "ien-00000000000000001"
	)
	root, port := startAdminTunnelFixture(t, 12*time.Second)
	master, terminal := openAdminRegistrationTestPTY(t)
	if err := unix.IoctlSetWinsize(int(terminal.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 160}); err != nil {
		t.Fatal(err)
	}
	original := adminRegistrationTestTermios(t, terminal)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	var stdout bytes.Buffer
	finished := startAdminAttachTestPTY(t, ctx, cancel, []string{"--port", port, "console"}, terminal, &stdout)
	var output bytes.Buffer
	var transcript bytes.Buffer
	readAdminRegistrationTestPTY(t, master, &output, "iori> ")
	assertAdminRegistrationTestEchoDisabled(t, terminal)
	writeTerminal := func(line string) {
		t.Helper()
		if _, err := io.WriteString(master, line); err != nil {
			t.Fatal("could not write terminal input")
		}
	}
	// Tab changes only a new visible command. A menu does not submit a
	// request, and another Tab must leave a private argument untouched.
	writeTerminal("get dat\t")
	readAdminRegistrationTestPTY(t, master, &output, "get databases ")
	writeTerminal("\x15auth \t")
	readAdminRegistrationTestPTY(t, master, &output, "login  status")
	writeTerminal("\x15")
	// Repair a typo in the middle, then delete a typo at the end. Reading
	// this before Enter verifies that the editor displays as the user types.
	writeTerminal("get " + "projct" + "\x1b[D\x1b[De\x1b[F " + projectID + "q\x7f")
	readAdminRegistrationTestPTY(t, master, &output, "get project "+projectID)
	// A cursor passed as an inline option never becomes terminal output.
	writeTerminal(" --page-token=" + cursor)
	readAdminRegistrationTestPTY(t, master, &output, "--page-token=*")
	_, _ = transcript.Write(output.Bytes())
	writeTerminal("\r")
	output.Reset()
	readAdminRegistrationTestPTY(t, master, &output, "\niori> ")
	_, _ = transcript.Write(output.Bytes())
	writeTerminal("\x1b[200~logs env " + pastedEnv + " --help\x1b[201~\r")
	output.Reset()
	readAdminRegistrationTestPTY(t, master, &output, "\niori> ")
	_, _ = transcript.Write(output.Bytes())
	writeTerminal("member invite --email=" + address + "\t")
	readAdminRegistrationTestPTY(t, master, &transcript, "member invite --email=*")
	writeTerminal("\r")
	output.Reset()
	readAdminRegistrationTestPTY(t, master, &output, "\niori> ")
	_, _ = transcript.Write(output.Bytes())
	// One write starts a file, supplies the contents and terminator, then
	// leaves an ordinary command in the batch. The latter stays hidden.
	writeTerminal("\x1b[200~put private.txt\r" + password + "\tget dat\t\r.\rget project " + queuedID + "\rhelp\r\x1b[201~")
	output.Reset()
	readAdminRegistrationTestPTY(t, master, &output, "\r\x1b[2Kiori> ")
	marker := waitForAdminTerminalFile(t, root, "private.txt")
	if marker != password+"\tget dat\t\n" {
		t.Fatal("the terminal changed protected file contents")
	}
	// Confirm visibility before Enter after the multiline paste. Clear
	// each line so it never reaches the worker.
	grantCreate := "grant create --account " + accountID + " --project " + projectID
	grantRevoke := "grant revoke " + bindingID + " --project " + projectID
	projectGrant := "project grant --project " + projectID + " --confirm " + projectID
	assign := "env assign --env " + envID
	for _, input := range []struct{ line, display string }{
		{"logs env/" + envID, "logs env/" + envID},
		{"logs env/" + envID + " --source ingress --limit 20", "logs env/" + envID + " --source ingress --limit 20"},
		{"logs env " + envID + " --source build --limit 20", "logs env " + envID + " --source build --limit 20"},
		{"top env/" + envID + " --since 15m --step 1m", "top env/" + envID + " --since 15m --step 1m"},
		{"top env " + envID + " -o wide", "top env " + envID + " -o wide"},
		{"auth login --registration --acr 2 --no-browser --callback-port 48123", "auth login --registration --acr 2 --no-browser --callback-port 48123"},
		{"image import --source=" + password, "image import *"},
		{"image import --example notes", "image import --example notes"},
		{"image import --example " + password, "image import --example *"},
		{"iori logs build --env " + envID, "iori logs build --env " + envID},
		{projectGrant + " --reservation=" + operation, projectGrant + " --reservation=" + operation},
		{projectGrant + " --resume iam.project.view/" + controllerID, projectGrant + " --resume iam.project.view/" + controllerID},
		{projectGrant + " --resume=iori.controller/" + userID, projectGrant + " --resume=*"},
		{assign + " --controller " + controllerID + " --expected-generation 0", assign + " --controller " + controllerID + " --expected-generation 0"},
		{assign + " --controller=" + address, assign + " --controller=*"},
		{assign + " --controller=" + controllerID + " --expected-generation=0 --intent-file=" + intent,
			assign + " --controller=" + controllerID + " --expected-generation=0 *"},
		{"app create --project " + projectID + " --reserve-only", "app create --project " + projectID + " --reserve-only"},
		{"env create --app " + appID + " --reserve-only", "env create --app " + appID + " --reserve-only"},
		{"env create --app " + appID + " --reserve-only=" + password, "env create --app " + appID + " --reserve-only=*"},
		{"create app --project project/" + projectID + " --plan", "create app --project project/" + projectID + " --plan"},
		{"iori create env --app app/" + appID + " --reserve-only", "iori create env --app app/" + appID + " --reserve-only"},
		{"create app --confirm-grant=" + password, "create app --confirm-grant=*"},
		{"create env --app=app/" + password, "create env --app=*"},
		{grantCreate + " --user " + userID + " --role iam.project.view", grantCreate + " --user " + userID + " --role iam.project.view"},
		{"grant create --role=iam.project.view --user=" + userID, "grant create --role=iam.project.view --user=" + userID},
		{grantRevoke + " --confirm " + bindingID, grantRevoke + " --confirm " + bindingID},
		{"grant revoke grant/" + bindingID + " --project=" + projectID + " --confirm=" + bindingID,
			"grant revoke grant/" + bindingID + " --project=" + projectID + " --confirm=" + bindingID},
		{"grant create --user " + badUser, "grant create --user *"},
		{"grant create --user=" + badUser[:len(badUser)-1], "grant create --user=*"},
		{"grant create --role=" + badRole, "grant create --role=*"},
		{"grant create --role=iori.operator --app " + appID + " --env " + envID,
			"grant create --role=iori.operator --app " + appID + " --env " + envID},
		{"grant create --role iori.operator-private", "grant create --role *"},
		{"grant create --role iori.database_migrator --database database/" + dbCatalogSource,
			"grant create --role iori.database_migrator --database database/" + dbCatalogSource},
		{"grant revoke --database=database/private", "grant revoke --database=*"},
		{"auth status --account account/" + accountID, "auth status --account account/" + accountID},
		{"auth status --account=account/" + password, "auth status --account=*"},
		{"context use --account account/" + accountID + " --project project/" + projectID,
			"context use --account account/" + accountID + " --project project/" + projectID},
		{"context current -o name", "context current -o name"},
		{"context use --project=project/" + password, "context use --project=*"},
		{"spec export env/" + envID + " --revision 3 --out-file=" + password,
			"spec export env/" + envID + " --revision 3 --out-file=*"},
		{"member invite --account account/" + accountID, "member invite --account account/" + accountID},
		{"grant create --project project/" + projectID + " --user member/" + userID,
			"grant create --project project/" + projectID + " --user member/" + userID},
		{"grant revoke grant/" + bindingID + " --confirm grant/" + bindingID,
			"grant revoke grant/" + bindingID + " --confirm grant/" + bindingID},
		{"grant create --user member/" + badUser, "grant create --user *"},
		{"grant revoke grant/" + bindingID + " --confirm grant/" + badGrant, "grant revoke grant/" + bindingID + " --confirm *"},
		{"get projects --account account/" + accountID, "get projects --account account/" + accountID},
		{"get grants --project project/" + projectID, "get grants --project project/" + projectID},
		{"get apps --project project/" + projectID, "get apps --project project/" + projectID},
		{"get envs --app=app/" + appID, "get envs --app=app/" + appID},
		{"get revisions --env=env/" + envID, "get revisions --env=env/" + envID},
		{"get events --for env/" + envID + " -o wide", "get events --for env/" + envID + " -o wide"},
		{"events --for env/" + envID + " -o wide", "events --for env/" + envID + " -o wide"},
		{"iori events --env env/" + envID, "iori events --env env/" + envID},
		{"events --page-token=" + password, "events --page-token=*"},
		{"events --for env/" + password, "events --for *"},
		{"get projects --account=account/" + password, "get projects --account=*"},
		{"get grants --project app/" + projectID, "get grants --project *"},
		{"get revisions --env=env/" + password, "get revisions --env=*"},
		{"status env/" + envID + " --revision 3", "status env/" + envID + " --revision 3"},
		{"status --env env/" + envID, "status --env env/" + envID},
		{"status env " + envID, "status env " + envID},
		{"resume --operation " + operation, "resume --operation " + operation},
		{"get envs --app app/" + password, "get envs --app *"},
		{"status --env=env/" + password, "status --env=*"},
		{"grant revoke " + badGrant, "grant revoke *"},
		{"grant revoke grant/" + badGrant, "grant revoke grant/*"},
		{grantRevoke + " --confirm=" + badGrant, grantRevoke + " --confirm=*"},
		{"grant create --confirm=" + bindingID, "grant create *"},
		{"member invite --user=" + userID, "member invite *"},
		{"project grant --confirm=" + address, "project grant --confirm=*"},
		{"logs db --env " + envID + " --database=" + password, "logs db --env " + envID + " *"},
	} {
		_, _ = transcript.Write(output.Bytes())
		output.Reset()
		writeTerminal(input.line)
		readAdminRegistrationTestPTY(t, master, &output, input.display)
		writeTerminal("\x15")
	}
	writeTerminal("exit\r")
	select {
	case exit := <-finished:
		if exit != 0 {
			t.Fatalf("the terminal console exited %d after help and exit", exit)
		}
	case <-ctx.Done():
		t.Fatal("the terminal console did not finish")
	}
	readAdminRegistrationTestPTY(t, master, &output, "\x1b[?2004l")
	_, _ = transcript.Write(output.Bytes())
	for _, private := range []string{password, address, cursor, queuedID, pastedEnv, intent, "iori.controller/" + userID,
		badUser[:len(badUser)-1], badGrant[:len(badGrant)-1], badRole, "iori.operator-private"} {
		if bytes.Contains(transcript.Bytes(), []byte(private)) || bytes.Contains(stdout.Bytes(), []byte(private)) {
			t.Fatal("the console exposed protected input")
		}
	}
	if strings.Contains(stdout.String(), "get project "+projectID) || strings.ContainsRune(stdout.String(), '\x00') ||
		!strings.Contains(stdout.String(), "Enter file contents") {
		t.Fatal("the terminal editor contaminated or replaced worker stdout")
	}
	if after := adminRegistrationTestTermios(t, terminal); after != original {
		t.Fatal("the console did not restore the original terminal settings")
	}
	waitAdminTunnelWorkspaceClean(t, root)
}

func TestConsoleCompletionCanBeDisplayed(t *testing.T) {
	for verb, list := range completionWords(true) {
		for _, name := range strings.Fields(list) {
			cmd := strings.TrimSpace(verb + " " + name)
			if adminConsoleVisiblePrefix([]byte(cmd)) != len(cmd) {
				t.Errorf("completion obscured %q", cmd)
			}
		}
	}
}

func TestAdminConsoleVisibleRegistrationValues(t *testing.T) {
	const user = "usr00000000000000001"
	const controller = "sva00000000000000001"
	for _, tc := range []struct {
		line string
		want string
	}{
		{"apply env/" + getTestEnv + " -f private.yaml", "apply env/" + getTestEnv + " -f "},
		{"deploy env " + getTestEnv + " --if-revision 3", "deploy env " + getTestEnv + " --if-revision 3"},
		{"stop env/" + getTestEnv + " --revision 1", "stop env/" + getTestEnv + " --revision 1"},
		{"start env/" + getTestEnv + " --intent-file private.json", "start env/" + getTestEnv + " --intent-file "},
		{"delete env/" + getTestEnv + " --app app/" + reservationApp + " --if-revision 0 --confirm env/" + getTestEnv,
			"delete env/" + getTestEnv + " --app app/" + reservationApp + " --if-revision 0 --confirm env/" + getTestEnv},
		{"delete env/" + getTestEnv + " --confirm=private-value", "delete env/" + getTestEnv + " --confirm="},
		{"project grant --resume iam.project.view/" + controller, "project grant --resume iam.project.view/" + controller},
		{"project grant --resume=iori.controller/" + controller, "project grant --resume=iori.controller/" + controller},
		{"project grant --resume iori.operator/" + user, "project grant --resume iori.operator/" + user},
		{"project grant --resume=iori.image_user/" + user, "project grant --resume=iori.image_user/" + user},
		{"project grant --resume iori.image_publisher/" + user, "project grant --resume iori.image_publisher/" + user},
		{"project grant --resume=iori.operator/" + controller, "project grant --resume="},
		{"project grant --resume iam.project.view/" + user, "project grant --resume "},
		{"project grant --resume=iori.impostor/" + user, "project grant --resume="},
		{"project grant --resume=iam.project.view/" + controller[:len(controller)-1], "project grant --resume="},
		{"project grant --resume=iori.controller/" + controller + "/private", "project grant --resume="},
		{"env assign --controller sva-controller-a", "env assign --controller "},
		{"env assign --controller=" + controller[:len(controller)-1], "env assign --controller="},
		{"env assign --controller=" + user, "env assign --controller="},
		{"app create --controller=" + controller, "app create "},
		{"env assign --expected-generation 12", "env assign --expected-generation 12"},
		{"env assign --expected-spec-revision 1", "env assign --expected-spec-revision 1"},
		{"env assign --expected-spec-revision=0", "env assign --expected-spec-revision="},
		{"env assign --expected-spec-revision=private", "env assign --expected-spec-revision="},
		{"env assign --expected-generation 9223372036854775807", "env assign --expected-generation "},
		{"env assign --expected-generation=-1", "env assign --expected-generation="},
		{"env assign --expected-generation=00", "env assign --expected-generation="},
		{"env assign --expected-generation=private", "env assign --expected-generation="},
		{"env assign --reserve-only", "env assign "},
		{"web check --env ien-0123456789abcdefg --component web", "web check --env ien-0123456789abcdefg --component web"},
		{"web check --component web --notes-token-file private-value", "web check --component web --notes-token-file "},
		{"web check --component web --note-ref private-value", "web check --component web --note-ref "},
		{"web check --component app --expect-marker private-value", "web check --component app --expect-marker "},
		{`web check --component app --expect-marker "private value" --env ` + getTestEnv, "web check --component app --expect-marker "},
		{"help database migration approve", "help database migration approve"},
		{"database migration preview --env env/" + migrationEnv, "database migration preview --env env/" + migrationEnv},
		{"spec render notes env/" + migrationEnv + " --stage migration --database-env env/" + migrationEnv, "spec render notes env/" + migrationEnv + " --stage migration --database-env env/" + migrationEnv},
		{"spec render notes --stage migration --database-env env/private", "spec render notes --stage migration --database-env "},
		{"spec render notes --stage private", "spec render notes --stage "},
		{"spec render notes --stage order --image private-value", "spec render notes --stage order --image "},
		{"spec render notes --stage order --image=" + fixtureImportImage, "spec render notes --stage order --image="},
		{"database migration preview --env env/private", "database migration preview --env "},
		{"database migration preview --target-digest=private", "database migration preview "},
		{"database migration approve --target-digest=" + migrationTarget, "database migration approve --target-digest=" + migrationTarget},
		{"database migration approve --target-digest=private", "database migration approve --target-digest="},
		{"database migration approve --decision-id 40a03bdc-b55f-4944-97dd-dc8a43aecae8", "database migration approve --decision-id 40a03bdc-b55f-4944-97dd-dc8a43aecae8"},
		{"database migration approve --decision-id=private", "database migration approve --decision-id="},
	} {
		visible := adminConsoleVisiblePrefix([]byte(tc.line))
		if got := tc.line[:visible]; got != tc.want {
			t.Errorf("visible prefix for %q = %q, want %q", tc.line, got, tc.want)
		}
	}
}

func waitForAdminTerminalFile(t *testing.T, root, name string) string {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		paths, err := filepath.Glob(filepath.Join(root, "tunnel-*", "session-*", name))
		if err == nil && len(paths) == 1 {
			if data, err := os.ReadFile(paths[0]); err == nil && len(data) != 0 {
				return string(data)
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the terminal did not supply the protected file")
	return ""
}

func TestAdminConsolePendingInputBeforePrompt(t *testing.T) {
	master, terminal := openAdminRegistrationTestPTY(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	editor, err := openAdminConsoleTerminal(ctx, terminal, terminal)
	if err != nil || editor == nil {
		t.Fatal("could not start terminal editor")
	}
	defer func() {
		if err := editor.Restore(); err != nil {
			t.Fatal(err)
		}
	}()
	console := editor.(*adminConsoleTerminal)
	for i := 0; i < 128; i++ {
		if !console.inputQueueEmpty() {
			t.Fatal("a clean prompt was masked")
		}
		if _, err := io.WriteString(master, "g"); err != nil {
			t.Fatal(err)
		}
		// Check immediately. Waiting for a read or a prompt here would let
		// the PTY finish moving pending bytes into the line discipline.
		if console.inputQueueEmpty() {
			t.Fatal("pending terminal input was classified as fresh typing")
		}
		if b, err := console.readByte(); err != nil || b != 'g' {
			t.Fatal("the queue check consumed or changed terminal input")
		}
	}
}

func TestAdminAttachConsoleTerminalRestoresOnFailure(t *testing.T) {
	for _, test := range []struct {
		name   string
		finish func(context.CancelFunc, net.Conn)
		exit   int
	}{
		{"interrupted", func(cancel context.CancelFunc, _ net.Conn) { cancel() }, 130},
		{"disconnected", func(_ context.CancelFunc, conn net.Conn) { _ = conn.Close() }, 3},
		{"duplicate request", func(_ context.CancelFunc, conn net.Conn) {
			_, _ = io.WriteString(conn, "\x00"+adminConsoleCommandFrame)
		}, 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			_ = listener.SetDeadline(time.Now().Add(5 * time.Second))
			master, terminal := openAdminRegistrationTestPTY(t)
			original := adminRegistrationTestTermios(t, terminal)
			ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
			var stdout bytes.Buffer
			port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
			finished := startAdminAttachTestPTY(t, ctx, cancel, []string{"--port", port, "console"}, terminal, &stdout)
			conn, err := listener.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			header, err := bufio.NewReader(conn).ReadString('\n')
			if err != nil || header != "console --terminal-v1\n" {
				t.Fatal("expected the terminal console handshake")
			}
			// Command output resembling both a prompt and a reserved frame
			// cannot request public input. Queue data before the real request.
			if _, err := (&adminTunnelOutput{conn}).Write([]byte("iori> \x00command\n")); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(master, "get project prj00000000000000001"); err != nil {
				t.Fatal(err)
			}
			for _, fragment := range []string{"\x00com", "mand\n"} {
				if _, err := io.WriteString(conn, fragment); err != nil {
					t.Fatal(err)
				}
			}
			var transcript bytes.Buffer
			readAdminRegistrationTestPTY(t, master, &transcript, "iori> ")
			assertAdminRegistrationTestEchoDisabled(t, terminal)
			test.finish(cancel, conn)
			select {
			case exit := <-finished:
				if exit != test.exit {
					t.Fatalf("attach exited %d, want %d", exit, test.exit)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("attach did not finish")
			}
			readAdminRegistrationTestPTY(t, master, &transcript, "\x1b[?2004l")
			if strings.Contains(transcript.String(), "prj00000000000000001") ||
				stdout.String() != "iori> \\x00command\n" || bytes.Count(transcript.Bytes(), []byte("iori> ")) != 1 {
				t.Fatal("untrusted output or buffered input reached the command editor")
			}
			if after := adminRegistrationTestTermios(t, terminal); after != original {
				t.Fatal("attach did not restore the original terminal settings")
			}
		})
	}
}

func TestAdminAttachConsoleTerminalInterrupt(t *testing.T) {
	const childPort = "IORI_ADMIN_CONSOLE_TEST_PORT"
	if port := os.Getenv(childPort); port != "" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		os.Exit(runAdminAttach(ctx, []string{"--port", port, "console"}, os.Stdin, io.Discard, os.Stderr))
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_ = listener.SetDeadline(time.Now().Add(5 * time.Second))
	master, terminal := openAdminRegistrationTestPTY(t)
	original := adminRegistrationTestTermios(t, terminal)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAdminAttachConsoleTerminalInterrupt$")
	child.Env = append(os.Environ(), childPort+"="+strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
	child.Stdin, child.Stderr = terminal, terminal
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	var childErr error
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		childErr = child.Wait()
	}()
	t.Cleanup(func() {
		cancel()
		<-finished
	})
	conn, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(conn)
	if header, err := reader.ReadString('\n'); err != nil || header != "console --terminal-v1\n" {
		t.Fatal("expected the terminal console handshake")
	}
	if _, err := io.WriteString(conn, "\x00"+adminConsolePrivateFrame); err != nil {
		t.Fatal(err)
	}
	var transcript bytes.Buffer
	assertAdminRegistrationTestEchoDisabled(t, terminal)
	if _, err := io.WriteString(master, "unsubmitted-private-input\x03"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-finished:
		if exit, ok := childErr.(*exec.ExitError); !ok || exit.ExitCode() != 130 {
			t.Fatalf("Ctrl-C did not cancel the terminal console with exit 130: %v", childErr)
		}
	case <-ctx.Done():
		t.Fatal("the terminal console did not react to Ctrl-C")
	}
	readAdminRegistrationTestPTY(t, master, &transcript, "The console session ended")
	if strings.Contains(transcript.String(), "unsubmitted-private-input") {
		t.Fatal("the interrupted input appeared in the terminal")
	}
	if after := adminRegistrationTestTermios(t, terminal); after != original {
		t.Fatal("Ctrl-C did not restore the original terminal settings")
	}
}
