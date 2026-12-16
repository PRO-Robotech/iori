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
	"os"
	"regexp"
	"strings"
	"unicode/utf8"
)

const adminRegisterUsage = `Usage: iori admin register --email EMAIL

Enter the password and the code from the Kaname email on stdin.
Connect through the local port-forward with iori admin attach --port 17240 register --email EMAIL.
On Linux, the terminal hides both values. Protected stdin also accepts two lines.`

var (
	adminRegisterEmail = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
	errAdminSecretLine = errors.New("expected a non-empty UTF-8 line on protected stdin")
)

func runAdminRegister(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("admin register", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	email := flags.String("email", "", "email address for the Kaname account")
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, adminRegisterUsage)
		return 0
	}
	address := strings.TrimSpace(*email)
	if err != nil || flags.NArg() != 0 || len(address) > 254 || !utf8.ValidString(address) ||
		strings.ContainsRune(address, 0) || !adminRegisterEmail.MatchString(address) {
		fmt.Fprintln(stderr, "A valid --email is required. See iori admin register --help.")
		return 2
	}
	client, err := newAdminRegistrationClient(os.Getenv("IORI_ADMIN_KANAME_ORIGIN"), os.Getenv("IORI_ADMIN_CA_FILE"))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	defer client.http.CloseIdleConnections()
	return runAdminRegistration(ctx, client, address, nil, stdin, stdout, stderr)
}

func runAdminRegistration(ctx context.Context, client *adminRegistrationClient, address string, mailbox *adminTestMailbox,
	stdin io.Reader, stdout, stderr io.Writer,
) (exit int) {
	stdin, restore, err := protectAdminRegistrationInput(ctx, stdin)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 3
	}
	if restore != nil {
		defer func() {
			if err := restore(); err != nil {
				fmt.Fprintln(stderr, "Could not restore the original terminal settings.")
				if exit == 0 {
					exit = 3
				}
			}
		}()
	}
	input := bufio.NewReaderSize(stdin, adminRegistrationFormLimit+2)
	fmt.Fprintln(stderr, "Kaname password required on stdin.")
	password, err := readAdminRegistrationLine(input, false)
	if err != nil {
		return adminRegistrationInputError(ctx, stderr, "the Kaname password", err)
	}
	if mailbox != nil {
		address = mailbox.address
	}
	err = client.register(ctx, address, password)
	clear(password)
	if err != nil {
		return adminRegistrationError(ctx, stderr, "Kaname registration", err)
	}
	var code []byte
	if mailbox != nil {
		code, err = mailbox.verificationCode(ctx)
		if err != nil {
			return adminRegistrationError(ctx, stderr, "Kind test mailbox verification", err)
		}
	} else {
		// Kaname queues the verification email within the registration transaction.
		fmt.Fprintln(stderr, "Enter the code from the Kaname email on stdin.")
		code, err = readAdminRegistrationLine(input, true)
		if err != nil {
			result := adminRegistrationInputError(ctx, stderr, "the email verification code", err)
			if result == 3 {
				fmt.Fprintln(stderr, "Sign in at the Kaname login page to continue email verification.")
			}
			return result
		}
	}
	err = client.confirmEmail(ctx, code)
	clear(code)
	if err != nil {
		result := adminRegistrationError(ctx, stderr, "Kaname email verification", err)
		if mailbox == nil && result == 10 {
			fmt.Fprintln(stderr, "Sign in at the Kaname login page to continue if verification remains pending.")
		}
		return result
	}
	if mailbox != nil {
		fmt.Fprintf(stdout, "Kaname registration complete. Email verified: %s\n", address)
		return 0
	}
	fmt.Fprintln(stdout, "Kaname registration complete. Email verified.")
	return 0
}

func protectAdminRegistrationInput(ctx context.Context, stdin io.Reader) (io.Reader, func() error, error) {
	if stdin == nil {
		return nil, nil, errors.New("Registration requires protected stdin.")
	}
	if file, ok := stdin.(*os.File); ok {
		info, err := file.Stat()
		if err != nil {
			return nil, nil, errors.New("Cannot inspect stdin for terminal echo.")
		}
		if info.Mode()&os.ModeCharDevice != 0 {
			return openAdminRegistrationTerminal(ctx, file)
		}
	}
	return stdin, nil, nil
}

func readAdminRegistrationLine(input *bufio.Reader, allowEOF bool) ([]byte, error) {
	line, err := input.ReadSlice('\n')
	if err != nil && !(allowEOF && errors.Is(err, io.EOF)) {
		clear(line)
		return nil, errAdminSecretLine
	}
	raw := line
	if value, terminated := bytes.CutSuffix(line, []byte("\n")); terminated {
		line = bytes.TrimSuffix(value, []byte("\r"))
	}
	if len(line) == 0 || len(line) > adminRegistrationFormLimit || !utf8.Valid(line) || bytes.IndexByte(line, 0) >= 0 {
		clear(raw)
		return nil, errAdminSecretLine
	}
	return line, nil
}

func adminRegistrationError(ctx context.Context, stderr io.Writer, stage string, err error) int {
	if errors.Is(ctx.Err(), context.Canceled) {
		fmt.Fprintln(stderr, "Kaname registration canceled.")
		return 130
	}
	fmt.Fprintf(stderr, "%s failed: %s.\n", stage, err)
	return 10
}

func adminRegistrationInputError(ctx context.Context, stderr io.Writer, field string, err error) int {
	if errors.Is(ctx.Err(), context.Canceled) {
		fmt.Fprintln(stderr, "Kaname registration canceled.")
		return 130
	}
	fmt.Fprintf(stderr, "Cannot read %s: %s.\n", field, err)
	return 3
}
