// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const adminAttachUsage = `Usage:
  iori admin attach --port PORT register --email EMAIL
  iori admin attach --port PORT register --test-mailbox
` + adminAttachAuthUsage + `
  iori admin attach --port PORT console

The site operator provides a loopback-only Kubernetes port-forward to iori-admin-0 on the client machine.
The default local port 17240 carries the admin connection. Local port 48123 carries the browser sign-in callback.
Press Tab at the console prompt to complete commands and resource types.
The terminal shows ordinary console commands and hides private input.
The Kind test mailbox assigns and verifies a synthetic email. Enter only the password.`

const adminAttachAuthUsage = `  iori admin attach --port PORT auth register [-o table|json]
  iori admin attach --port PORT auth verify-email [--resend] [-o table|json]
  iori admin attach --port PORT auth recover [--complete] [-o table|json]`

var errAdminTunnelInput = errors.New("could not send protected input to the Iori admin tunnel")

func runAdminAttach(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) (exit int) {
	flags := newCommandFlags("admin attach")
	port := flags.String("port", strconv.Itoa(adminTunnelPort), "local port of the Kubernetes port-forward")
	positionals, err := flags.parseArgs(args, false)
	if errors.Is(err, flag.ErrHelp) || err == nil && adminAttachHelpRequested(positionals) {
		fmt.Fprintln(stdout, adminAttachUsage)
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	command, valid := parseAdminTunnelCommand(positionals)
	portNumber, portErr := strconv.ParseUint(*port, 10, 16)
	if !valid || portErr != nil || portNumber == 0 || strconv.FormatUint(portNumber, 10) != *port {
		fmt.Fprintln(stderr, adminAttachUsage)
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, adminTunnelTimeout)
	defer cancel()
	isConsole := command.isConsole()
	var terminal adminAttachTerminal
	if isConsole {
		terminal, err = openAdminConsoleTerminal(ctx, stdin, stderr)
	}
	var input io.Reader
	var restore func() error
	if terminal != nil {
		restore = terminal.Restore
		command.terminal = true
	} else if err == nil {
		input, restore, err = protectAdminRegistrationInput(ctx, stdin)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 3
	}
	var inputDone <-chan struct{}
	if restore != nil {
		command.interactive = isConsole
		defer func() {
			cancel()
			if inputDone != nil {
				<-inputDone
			}
			if restore() != nil {
				fmt.Fprintln(stderr, "Could not restore the original terminal settings.")
				if exit == 0 {
					exit = 3
				}
			}
		}()
	}
	conn, err := (&net.Dialer{Timeout: adminTunnelHandshake}).DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", *port))
	if err != nil {
		if ctx.Err() != nil {
			return ioriclient.ExitCode(ctx.Err())
		}
		fmt.Fprintln(stderr, "Cannot reach the Iori admin tunnel on localhost.")
		return 3
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetWriteDeadline(time.Now().Add(adminTunnelHandshake))
	if _, err := io.WriteString(conn, command.line()); err != nil {
		fmt.Fprintln(stderr, errAdminTunnelInput)
		return 3
	}
	_ = conn.SetWriteDeadline(time.Time{})

	inputErrors := make(chan error, 1)
	readInputDone := make(chan struct{})
	inputDone = readInputDone
	requests := make(chan string, 1)
	var inputState atomic.Int32
	var onRequest func(string) error
	if terminal != nil {
		onRequest = func(mode string) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !inputState.CompareAndSwap(adminInputIdle, adminInputRequested) {
				if inputState.Load() == adminInputEnded {
					// A trailing prompt can race the worker's discovery of EOF.
					return nil
				}
				return errAdminTunnelInput
			}
			requests <- mode
			return nil
		}
	}
	go func() {
		defer close(readInputDone)
		var err error
		if terminal == nil {
			_, err = io.Copy(adminAttachInput{conn}, input)
		} else {
			err = sendAdminConsoleInput(ctx, conn, terminal, requests, &inputState)
		}
		if err == nil {
			_, err = conn.Write([]byte{0})
		}
		if err != nil {
			inputErrors <- errAdminTunnelInput
			_ = conn.Close()
		}
	}()
	exit, err = readAdminTunnelFrames(conn, stdout, onRequest)
	if err == nil {
		return exit
	}
	if isConsole {
		fmt.Fprintln(stderr, "The console session ended. Its files and sign-in are not available in a new session. Check the original operation before repeating a write.")
		fmt.Fprintln(stderr, "After signing in again, check the saved ID with account status --operation IOP_ID, member status --operation IOP_ID, project status --operation IOP_ID or operation get --id IOR_ID.")
		fmt.Fprintln(stderr, "Without a project operation ID, check get projects --account ACCOUNT_ID. For access, check get grant/BINDING_ID --project PROJECT_ID. Use get databases --env ENV_ID to inspect declarations only.")
	} else {
		switch command.auth.name {
		case "auth register", "auth verify-email":
			fmt.Fprintf(stderr, "To continue or check email verification, run iori admin attach --port %s auth verify-email.\n", *port)
		case "auth recover":
			if command.auth.selfService.complete {
				fmt.Fprintln(stderr, "Check sign-in with the new password before requesting another recovery code.")
			} else {
				fmt.Fprintf(stderr, "If the recovery email arrives, continue with iori admin attach --port %s auth recover --complete.\n", *port)
			}
		}
	}
	if ctx.Err() != nil {
		return ioriclient.ExitCode(ctx.Err())
	}
	select {
	case err := <-inputErrors:
		fmt.Fprintln(stderr, err)
	default:
		fmt.Fprintln(stderr, "The Iori admin tunnel ended before returning a session result.")
	}
	return 3
}

func adminAttachHelpRequested(args []string) bool {
	if len(args) < 2 || (args[len(args)-1] != "--help" && args[len(args)-1] != "-h") {
		return false
	}
	switch args[0] {
	case "console", "register":
		return len(args) == 2
	case "auth":
		if len(args) == 2 {
			return true
		}
		_, valid := parseAdminTunnelAuth(args[1 : len(args)-1])
		return valid
	}
	return false
}

type adminAttachTerminal interface {
	ReadLine(mode string) ([]byte, error)
	Restore() error
}

const (
	adminInputIdle int32 = iota
	adminInputRequested
	adminInputEnded
)

func sendAdminConsoleInput(ctx context.Context, conn io.Writer, terminal adminAttachTerminal, requests <-chan string, inputState *atomic.Int32) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case mode := <-requests:
			line, err := terminal.ReadLine(mode)
			if err != nil && err != io.EOF {
				return err
			}
			if err == io.EOF {
				inputState.Store(adminInputEnded)
			} else {
				// The worker can request the next line as soon as it receives
				// this one, including before Write returns on the client.
				inputState.Store(adminInputIdle)
			}
			if len(line) != 0 {
				_, writeErr := (adminAttachInput{conn}).Write(line)
				clear(line)
				if writeErr != nil {
					return writeErr
				}
			}
			if err == io.EOF {
				return nil
			}
		}
	}
}

type adminAttachInput struct{ io.Writer }

func (w adminAttachInput) Write(data []byte) (int, error) {
	if bytes.IndexByte(data, 0) >= 0 {
		return 0, errAdminTunnelInput
	}
	return w.Writer.Write(data)
}

func readAdminTunnelOutput(input io.Reader, stdout io.Writer) (int, error) {
	return readAdminTunnelFrames(input, stdout, nil)
}

func readAdminTunnelFrames(input io.Reader, stdout io.Writer, request func(string) error) (int, error) {
	reader := bufio.NewReader(input)
	for {
		if _, err := reader.Peek(1); err != nil {
			return 0, err
		}
		data, _ := reader.Peek(reader.Buffered())
		output, _, framed := bytes.Cut(data, []byte{0})
		if len(output) != 0 {
			if _, err := stdout.Write(output); err != nil {
				return 0, err
			}
			_, _ = reader.Discard(len(output))
		}
		if !framed {
			continue
		}
		_, _ = reader.Discard(1)
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return 0, err
		}
		frame := string(line)
		if request != nil && (frame == adminConsoleCommandFrame || frame == adminConsolePrivateFrame) {
			if err := request(frame); err != nil {
				return 0, err
			}
			continue
		}
		value := frame[:len(frame)-1]
		exit, err := strconv.ParseUint(value, 10, 8)
		if err != nil || strconv.FormatUint(exit, 10) != value {
			return 0, errors.New("invalid admin tunnel exit status")
		}
		return int(exit), nil
	}
}
