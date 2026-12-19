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
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const adminAttachUsage = `Usage:
  iori admin attach --port PORT register --email EMAIL
  iori admin attach --port PORT register --test-mailbox
  iori admin attach --port PORT console

Connects to a local Kubernetes port-forward. Terminal input is hidden.
The Kind test mailbox assigns and verifies a synthetic email. Enter only the password.`

var errAdminTunnelInput = errors.New("could not send protected input to the Iori admin tunnel")

func runAdminAttach(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) (exit int) {
	flags := flag.NewFlagSet("admin attach", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	port := flags.String("port", strconv.Itoa(adminTunnelPort), "local port of the Kubernetes port-forward")
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) || err == nil && flags.NArg() == 2 &&
		(flags.Arg(0) == "console" || flags.Arg(0) == "register") &&
		(flags.Arg(1) == "--help" || flags.Arg(1) == "-h") {
		fmt.Fprintln(stdout, adminAttachUsage)
		return 0
	}
	command, valid := parseAdminTunnelCommand(flags.Args())
	portNumber, portErr := strconv.ParseUint(*port, 10, 16)
	if err != nil || !valid || portErr != nil || portNumber == 0 || strconv.FormatUint(portNumber, 10) != *port {
		fmt.Fprintln(stderr, adminAttachUsage)
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, adminTunnelTimeout)
	defer cancel()
	input, restore, err := protectAdminRegistrationInput(ctx, stdin)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 3
	}
	var inputDone <-chan struct{}
	if restore != nil {
		command.interactive = command.email == "" && !command.testMailbox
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
	go func() {
		defer close(readInputDone)
		_, err := io.Copy(adminAttachInput{conn}, input)
		if err == nil {
			_, err = conn.Write([]byte{0})
		}
		if err != nil {
			inputErrors <- errAdminTunnelInput
			_ = conn.Close()
		}
	}()
	exit, err = readAdminTunnelOutput(conn, stdout)
	if err == nil {
		return exit
	}
	if command.email == "" && !command.testMailbox {
		fmt.Fprintln(stderr, "The console session ended. Its files and sign-in are not available in a new session. Check the original operation before repeating a write.")
		fmt.Fprintln(stderr, "After signing in again, use project status --operation IOP_ID for a project or operation get --id IOR_ID for an Iori operation. Without a project operation ID, check get projects --account ACCOUNT_ID.")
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

type adminAttachInput struct{ io.Writer }

func (w adminAttachInput) Write(data []byte) (int, error) {
	if bytes.IndexByte(data, 0) >= 0 {
		return 0, errAdminTunnelInput
	}
	return w.Writer.Write(data)
}

func readAdminTunnelOutput(input io.Reader, stdout io.Writer) (int, error) {
	var data [4096]byte
	for {
		n, err := input.Read(data[:])
		output, status, found := bytes.Cut(data[:n], []byte{0})
		if _, writeErr := stdout.Write(output); writeErr != nil {
			return 0, writeErr
		}
		if found {
			reader := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(status), input), 16)
			line, err := reader.ReadSlice('\n')
			if err != nil {
				return 0, err
			}
			value := string(line[:len(line)-1])
			exit, err := strconv.ParseUint(value, 10, 8)
			if err != nil || strconv.FormatUint(exit, 10) != value {
				return 0, errors.New("invalid admin tunnel exit status")
			}
			return int(exit), nil
		}
		if err != nil {
			return 0, err
		}
	}
}
