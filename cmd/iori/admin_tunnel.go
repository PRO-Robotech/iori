// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	adminTunnelAddress        = "127.0.0.1:17240"
	adminTunnelPort           = 17240
	adminTunnelCallback       = 48123
	adminTunnelWorkerEnv      = "IORI_ADMIN_TUNNEL_WORKER"
	adminTunnelTimeout        = 30 * time.Minute
	adminTunnelHandshake      = 5 * time.Second
	adminTunnelCommandLimit   = 512
	adminTunnelInputChunk     = 4 << 10
	adminTunnelBufferedChunks = 128
)

type adminTunnelWorkspaceKey struct{}
type adminConsoleInputKey struct{}

const (
	adminConsoleCommandFrame = "command\n"
	adminConsolePrivateFrame = "private\n"
)

type adminTunnelCommand struct {
	interactive bool
	terminal    bool
	email       string
	testMailbox bool
	auth        command
}

func parseAdminTunnelCommand(args []string) (adminTunnelCommand, bool) {
	switch {
	case len(args) == 1 && args[0] == "console":
		return adminTunnelCommand{}, true
	case len(args) == 2 && args[0] == "register" && args[1] == "--test-mailbox":
		return adminTunnelCommand{testMailbox: true}, true
	case len(args) == 3 && args[0] == "register" && args[1] == "--email":
		email := args[2]
		if len(email) <= 254 && utf8.ValidString(email) &&
			strings.IndexFunc(email, unicode.IsControl) < 0 && adminRegisterEmail.MatchString(email) {
			return adminTunnelCommand{email: email}, true
		}
	case len(args) >= 2 && args[0] == "auth":
		return parseAdminTunnelAuth(args[1:])
	}
	return adminTunnelCommand{}, false
}

// Authentication uses a separate tunnel worker and reads all private values
// from its protected stdin. The handshake carries only action and format.
func parseAdminTunnelAuth(args []string) (adminTunnelCommand, bool) {
	cmd := command{name: "auth " + args[0], profile: "default", output: "table"}
	if !isSelfServiceCommand(cmd.name) {
		return adminTunnelCommand{}, false
	}
	flags := newCommandFlags("admin attach " + cmd.name)
	selfServiceActionFlags(&cmd, flags)
	flags.StringVar(&cmd.output, "output", "table", "output format")
	flags.StringVar(&cmd.output, "o", "table", "output format")
	if flags.parse(args[1:]) != nil || flags.validateOutput(cmd.output, "table", "json") != nil {
		return adminTunnelCommand{}, false
	}
	cmd.selfService.attached = true
	return adminTunnelCommand{auth: cmd}, true
}

func (c adminTunnelCommand) isConsole() bool {
	return c.email == "" && !c.testMailbox && c.auth.name == ""
}

func readAdminTunnelCommand(r *bufio.Reader) (adminTunnelCommand, []byte, bool) {
	line, err := r.ReadSlice('\n')
	if err != nil || len(line) > adminTunnelCommandLimit {
		return adminTunnelCommand{}, nil, false
	}
	// The presentation flag is sent only by a terminal client. It never
	// changes authorization, allowed arguments or access to the workspace.
	if string(line) == "console --interactive\n" {
		return adminTunnelCommand{interactive: true}, line, true
	}
	if string(line) == "console --terminal-v1\n" {
		return adminTunnelCommand{interactive: true, terminal: true}, line, true
	}
	command, ok := parseAdminTunnelCommand(strings.Fields(string(line)))
	if !ok || string(line) != command.line() {
		return adminTunnelCommand{}, nil, false
	}
	return command, line, true
}

func (c adminTunnelCommand) line() string {
	if c.testMailbox {
		return "register --test-mailbox\n"
	}
	if c.auth.name != "" {
		line := c.auth.name
		if c.auth.selfService.resend {
			line += " --resend"
		}
		if c.auth.selfService.complete {
			line += " --complete"
		}
		if c.auth.output == "json" {
			line += " -o json"
		}
		return line + "\n"
	}
	if c.isConsole() {
		if c.terminal {
			return "console --terminal-v1\n"
		}
		if c.interactive {
			return "console --interactive\n"
		}
		return "console\n"
	}
	return "register --email " + c.email + "\n"
}

func runAdminPod(ctx context.Context) int {
	if os.Getenv("IORI_ADMIN_TUNNEL") != "enabled" {
		<-ctx.Done()
		return 0
	}
	executable, err := os.Executable()
	if err != nil {
		return 1
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", adminTunnelAddress)
	if err != nil {
		return 1
	}
	defer listener.Close()
	createWorker := func(childCtx context.Context, workspace string) *exec.Cmd {
		child := exec.CommandContext(childCtx, executable, "admin", "tunnel-worker")
		child.Dir = workspace
		child.Env = adminTunnelEnvironment(workspace)
		return child
	}
	if err := serveAdminTunnel(ctx, listener, func(ctx context.Context, conn net.Conn, release func()) {
		handleAdminTunnel(ctx, conn, adminWorkRoot, adminTunnelTimeout, createWorker, release)
	}); err != nil {
		return 1
	}
	return 0
}

func adminTunnelEnvironment(workspace string) []string {
	env := []string{
		adminTunnelWorkerEnv + "=enabled",
		"HOME=" + workspace,
		"TMPDIR=" + workspace,
	}
	for _, key := range []string{
		"CA_FILE", "KANAME_CA_FILE", "KANAME_ORIGIN", "READER_ID", "CONTROLLER_ID",
		"CLUSTER_ID", "INSTALLATION_ID", "ROUTE_CA_FILE",
		"OIDC_ISSUER", "OIDC_PUBLIC_KEY_FILE", "WORKLOAD_AUDIENCE",
		"PRIMARY_ORIGIN", "PRIMARY_AUDIENCE", "PRIMARY_CLIENT_ID",
		"REGISTRATION_ORIGIN", "REGISTRATION_CLIENT_ID",
		"VAULT_ORIGIN", "VAULT_AUDIENCE", "VAULT_CLIENT_ID",
		"MAILBOX_ORIGIN", "MAILBOX_CA_FILE",
		"NOTES_IMAGE",
	} {
		name := "IORI_ADMIN_" + key
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	return env
}

func serveAdminTunnel(ctx context.Context, listener net.Listener,
	handle func(context.Context, net.Conn, func()),
) error {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	var workers sync.WaitGroup
	defer func() {
		cancel()
		stop()
		workers.Wait()
	}()
	active := make(chan struct{}, 1)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case active <- struct{}{}:
			workers.Go(func() {
				handle(ctx, conn, func() { <-active })
			})
		default:
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = io.WriteString(conn, "Iori admin tunnel already has an active session.\n")
			writeAdminTunnelExit(conn, 3)
			_ = conn.Close()
		}
	}
}

func handleAdminTunnel(ctx context.Context, conn net.Conn, root string, timeout time.Duration,
	createWorker func(context.Context, string) *exec.Cmd, release func(),
) {
	release = sync.OnceFunc(release)
	defer release()
	defer conn.Close()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetReadDeadline(time.Now().Add(adminTunnelHandshake))
	input := bufio.NewReaderSize(conn, adminTunnelCommandLimit)
	session, command, ok := readAdminTunnelCommand(input)
	if !ok {
		_, _ = io.WriteString(conn, "Invalid Iori admin tunnel command.\n")
		writeAdminTunnelExit(conn, 2)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	workspace, err := os.MkdirTemp(root, "tunnel-")
	if err != nil {
		writeAdminTunnelExit(conn, 3)
		return
	}
	defer os.RemoveAll(workspace)

	readInput, writeInput, err := os.Pipe()
	if err != nil {
		writeAdminTunnelExit(conn, 3)
		return
	}
	defer writeInput.Close()
	stopInput := context.AfterFunc(ctx, func() { _ = writeInput.Close() })
	defer stopInput()
	child := createWorker(ctx, workspace)
	child.Stdin = readInput
	var output io.Writer = &adminTunnelOutput{conn}
	if session.terminal {
		// The terminal worker escapes its own text. Only its input requests
		// and this listener's exit status may contain an unescaped zero byte.
		output = conn
	}
	child.Stdout, child.Stderr = output, output
	err = child.Start()
	_ = readInput.Close()
	if err != nil {
		writeAdminTunnelExit(conn, 3)
		return
	}
	// The bounded queue leaves the socket reader free to observe a disconnect
	// while a child is waiting for an API response or a browser callback.
	inputDone := make(chan struct{})
	go func() {
		defer close(inputDone)
		forwardAdminTunnelInput(input, writeInput, bytes.Clone(command), cancel)
	}()
	defer func() {
		cancel()
		_ = conn.Close()
		_ = writeInput.Close()
		<-inputDone
	}()
	exit := 0
	err = child.Wait()
	var status *exec.ExitError
	if errors.As(err, &status) && status.ExitCode() >= 0 {
		exit = status.ExitCode()
	} else if err != nil {
		exit = 3
	}
	if os.RemoveAll(workspace) != nil {
		exit = 3
	}
	release()
	writeAdminTunnelExit(conn, exit)
}

// A zero byte from the client ends stdin while keeping the TCP connection
// open. TCP EOF itself means the client disconnected and cancels the worker.
func forwardAdminTunnelInput(input io.Reader, pipe *os.File, command []byte, cancel context.CancelFunc) {
	queue := make(chan []byte, adminTunnelBufferedChunks)
	drained := make(chan struct{})
	go func(ch <-chan []byte) {
		defer close(drained)
		defer pipe.Close()
		for chunk := range ch {
			_, err := pipe.Write(chunk)
			clear(chunk)
			if err != nil {
				return
			}
		}
	}(queue)
	defer func() {
		cancel()
		if queue != nil {
			close(queue)
		}
		<-drained
	}()
	queue <- command
	var data [adminTunnelInputChunk]byte
	defer clear(data[:])
	for {
		n, err := input.Read(data[:])
		if n != 0 {
			if queue == nil {
				return
			}
			body, extra, ended := bytes.Cut(data[:n], []byte{0})
			if len(body) != 0 {
				select {
				case queue <- bytes.Clone(body):
				default:
					return
				}
			}
			if ended {
				if len(extra) != 0 {
					return
				}
				close(queue)
				queue = nil
			}
		}
		if err != nil {
			return
		}
	}
}

// A zero byte on output introduces a control frame. Escape it in ordinary
// output even if a future console command writes binary data.
type adminTunnelOutput struct{ io.Writer }

func (w *adminTunnelOutput) Write(data []byte) (int, error) {
	if bytes.IndexByte(data, 0) < 0 {
		return w.Writer.Write(data)
	}
	if _, err := w.Writer.Write(bytes.ReplaceAll(data, []byte{0}, []byte(`\x00`))); err != nil {
		return 0, err
	}
	return len(data), nil
}

func writeAdminTunnelExit(w io.Writer, exit int) {
	_, _ = fmt.Fprintf(w, "\x00%d\n", exit)
}

func runAdminTunnelWorker(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer) int {
	input := bufio.NewReaderSize(stdin, adminTunnelCommandLimit)
	command, _, ok := readAdminTunnelCommand(input)
	if !ok {
		return 2
	}
	if command.testMailbox {
		return runAdminTestMailboxRegister(ctx, input, stdout, stderr)
	}
	if command.email != "" {
		return runAdminRegister(ctx, []string{"--email", command.email}, input, stdout, stderr)
	}
	if command.auth.name != "" {
		return runInstalledSelfService(ctx, command.auth, input, stdout, stderr)
	}
	workspace, err := os.Getwd()
	if err != nil {
		return 3
	}
	ctx = context.WithValue(ctx, adminTunnelWorkspaceKey{}, workspace)
	ctx = context.WithValue(ctx, reservationGuidanceKey{}, command.interactive)
	ctx, stdout, stderr = adminConsoleTunnelOutput(ctx, command, stdout, stderr)
	return runAdminConsole(ctx, nil, input, stdout, stderr)
}

func adminConsoleTunnelOutput(ctx context.Context, command adminTunnelCommand, stdout, stderr io.Writer) (context.Context, io.Writer, io.Writer) {
	if !command.terminal {
		return ctx, stdout, stderr
	}
	request := func(frame string) error {
		_, err := io.WriteString(stderr, "\x00"+frame)
		return err
	}
	ctx = context.WithValue(ctx, adminConsoleInputKey{}, request)
	return ctx, &adminTunnelOutput{stdout}, &adminTunnelOutput{stderr}
}

func adminTunnelWorkspace(ctx context.Context) string {
	workspace, _ := ctx.Value(adminTunnelWorkspaceKey{}).(string)
	return workspace
}

func validAdminTunnelFile(workspace, path string) bool {
	name := filepath.Base(path)
	return path == "" || (name != "iori" && profileName.MatchString(name) && (path == name || path == filepath.Join(workspace, name)))
}

// Keep the default name in the same namespace as explicit console files.
// The journal still enforces exclusive creation, owner identity, and mode.
func setAttachedIntent(workspace string, cmd *command) {
	if cmd.intentFile != "" || workspace == "" || (cmd.name == "copy" && cmd.copy.targetEnv != "") {
		return
	}
	switch cmd.name {
	case "copy", "app create", "env create", "env assign", "deploy", "rollback", "promote", "stop", "start",
		"secret create", "secret update", "secret delete", "config create", "config update", "config delete":
		cmd.intentFile = filepath.Join(workspace, "intent-"+rand.Text()+".intent.json")
	}
}

// The project selector is deterministic for one actor and request. Encode
// its full hash in an allowed filename without exposing the original path.
func attachedProjectIntent(workspace, selector string) string {
	digest := sha256.Sum256([]byte(filepath.Base(selector)))
	return filepath.Join(workspace, "proj-"+base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:])+".json")
}

func runAttachedAdminCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	cmd, err := parseCommand(args)
	if errors.Is(err, flag.ErrHelp) {
		return showParsedHelp(args, cmd, attachedConsoleHelp, stdout, stderr)
	}
	if err != nil && !errors.Is(err, errLoginCallbackRequiresNoBrowser) {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if cmd.profile != "default" {
		message := "The attached console uses the installed Iori profile."
		if cmd.name == "auth login" {
			message += " Omit --profile."
		}
		fmt.Fprintln(stderr, message)
		return 2
	}
	if isSelfServiceCommand(cmd.name) {
		fmt.Fprintln(stderr, "Exit the console, then run iori admin attach --port PORT "+cmd.name+" in your local terminal.")
		return 2
	}
	setAttachedIntent(adminTunnelWorkspace(ctx), &cmd)
	for _, path := range []string{cmd.specFile, cmd.intentFile, cmd.preconditionFile, cmd.valuesFile, cmd.outFile, cmd.copy.connections} {
		if !validAdminTunnelFile(adminTunnelWorkspace(ctx), path) {
			fmt.Fprintln(stderr, "The attached console uses files in the current session only.")
			return 2
		}
	}
	if cmd.name == "auth login" {
		if err != nil || (cmd.login.callbackPort != 0 && cmd.login.callbackPort != adminTunnelCallback) {
			fmt.Fprintf(stderr, "Attached browser login requires loopback callback port %d. Omit --callback-port to use it automatically.\n", adminTunnelCallback)
			return 2
		}
		cmd.login.noBrowser = true
		cmd.login.callbackPort = adminTunnelCallback
		return runAuthLogin(ctx, cmd, stdout, stderr)
	}
	cmd.inConsole = true
	return runParsedCommand(ctx, cmd, stdout, stderr)
}
