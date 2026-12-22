// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

type selfServiceOptions struct {
	email    string
	resend   bool
	complete bool
	attached bool
}

func isSelfServiceCommand(name string) bool {
	switch name {
	case "auth register", "auth verify-email", "auth recover":
		return true
	}
	return false
}

func parseSelfServiceCommand(cmd *command, flags *commandFlags, args []string) (command, error) {
	singleStringFlag(flags, "email", &cmd.selfService.email)
	selfServiceActionFlags(cmd, flags)
	if err := flags.parse(args); err != nil {
		return *cmd, err
	}
	if !profileName.MatchString(cmd.profile) {
		return *cmd, flags.argumentError("invalid Iori profile name")
	}
	if cmd.selfService.email != "" {
		cmd.selfService.email = strings.TrimSpace(cmd.selfService.email)
		if !validSelfServiceEmail(cmd.selfService.email) {
			return *cmd, flags.argumentError("invalid Kaname email")
		}
	}
	return *cmd, flags.validateOutput(cmd.output, "table", "json")
}

func selfServiceActionFlags(cmd *command, flags *commandFlags) {
	switch cmd.name {
	case "auth verify-email":
		flags.BoolVar(&cmd.selfService.resend, "resend", false, "request a new confirmation code")
	case "auth recover":
		flags.BoolVar(&cmd.selfService.complete, "complete", false, "use the existing recovery code to set a new password")
	}
}

func validSelfServiceEmail(email string) bool {
	return len(email) <= 254 && utf8.ValidString(email) && !strings.ContainsRune(email, 0) && adminRegisterEmail.MatchString(email)
}

func runLocalSelfService(ctx context.Context, cmd command, stdin io.Reader, stdout, stderr io.Writer) int {
	path, err := profilePath(cmd.profile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	configured, err := loadProfile(path)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if _, err := configured.verifier(); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	return runSelfServiceAtOrigin(ctx, cmd, configured.Issuer, configured.CAFile, stdin, stdout, stderr)
}

func runInstalledSelfService(ctx context.Context, cmd command, stdin io.Reader, stdout, stderr io.Writer) int {
	caFile := os.Getenv("IORI_ADMIN_CA_FILE")
	if caFile == "" {
		fmt.Fprintln(stderr, "The installed profile must provide the Kaname CA.")
		return 2
	}
	return runSelfServiceAtOrigin(ctx, cmd, os.Getenv("IORI_ADMIN_KANAME_ORIGIN"), caFile, stdin, stdout, stderr)
}

func runSelfServiceAtOrigin(ctx context.Context, cmd command, issuer, caFile string, stdin io.Reader, stdout, stderr io.Writer) int {
	origin, err := ioriclient.NormalizeOrigin(issuer)
	if err != nil || origin != issuer {
		fmt.Fprintln(stderr, "The trusted profile must specify a public Kaname HTTPS issuer.")
		return 2
	}
	transport, err := ioriclient.NewSingleExchangeTransport(caFile)
	if err != nil {
		fmt.Fprintln(stderr, "Cannot load the trusted Kaname CA.")
		return 2
	}
	client, err := newKanameAuthClient(origin, transport)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	defer client.http.CloseIdleConnections()
	return runSelfService(ctx, client, cmd, stdin, stdout, stderr)
}

type selfServiceResult struct {
	Status string `json:"status"`
	Next   string `json:"next"`
}

func runSelfService(ctx context.Context, client *kanameAuthClient, cmd command, stdin io.Reader, stdout, stderr io.Writer) (exit int) {
	guarded, restore, err := protectAdminRegistrationInput(ctx, stdin)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 3
	}
	if restore != nil {
		defer func() {
			if restore() != nil {
				fmt.Fprintln(stderr, "Could not restore the original terminal settings.")
				if exit == 0 {
					exit = 3
				}
			}
		}()
	}
	input := selfServiceInput{bufio.NewReaderSize(guarded, adminRegistrationFormLimit+2), stderr}
	address := cmd.selfService.email
	if address == "" {
		email, err := input.read("Kaname email address", cmd.name == "auth recover" && !cmd.selfService.complete)
		if err != nil {
			return adminRegistrationInputError(ctx, stderr, "the Kaname email address", err)
		}
		address = strings.TrimSpace(string(email))
		clear(email)
		if !validSelfServiceEmail(address) {
			fmt.Fprintln(stderr, "Enter a valid Kaname email address.")
			return 2
		}
	}
	var result selfServiceResult
	var code int
	switch cmd.name {
	case "auth register", "auth verify-email":
		result, code = verifySelfServiceEmail(ctx, client, cmd, address, input)
	case "auth recover":
		result, code = recoverSelfServiceAccess(ctx, client, cmd, address, input)
	}
	if code != 0 {
		return code
	}
	if cmd.output == "json" {
		err = json.NewEncoder(stdout).Encode(result)
	} else {
		_, err = fmt.Fprintln(stdout, result.Next)
	}
	if err != nil {
		fmt.Fprintln(stderr, "Could not write the Kaname result.")
		return 1
	}
	return 0
}

type selfServiceInput struct {
	reader *bufio.Reader
	stderr io.Writer
}

func (in selfServiceInput) read(prompt string, last bool) ([]byte, error) {
	if _, err := fmt.Fprintln(in.stderr, prompt+"."); err != nil {
		return nil, err
	}
	line, err := readAdminRegistrationLine(in.reader, last)
	value := bytes.Clone(line)
	clear(line)
	return value, err
}

func (in selfServiceInput) newPassword() ([]byte, error) {
	password, err := in.read("New Kaname password", false)
	if err != nil {
		return nil, err
	}
	confirmation, err := in.read("Repeat the new Kaname password", true)
	defer clear(confirmation)
	if err != nil {
		clear(password)
		return nil, err
	}
	if !bytes.Equal(password, confirmation) {
		clear(password)
		return nil, errors.New("the two password entries must match")
	}
	return password, nil
}

func verifySelfServiceEmail(ctx context.Context, client *kanameAuthClient, cmd command, address string, in selfServiceInput) (selfServiceResult, int) {
	var password []byte
	var err error
	verified := false
	stage := "Kaname sign-in"
	if cmd.name == "auth register" {
		stage = "Kaname registration"
		password, err = in.newPassword()
	} else {
		password, err = in.read("Kaname password", true)
	}
	if err != nil {
		return selfServiceResult{}, adminRegistrationInputError(ctx, in.stderr, "the Kaname password", err)
	}
	if cmd.name == "auth register" {
		err = client.register(ctx, address, password)
	} else {
		verified, err = client.loginForVerification(ctx, address, password)
	}
	clear(password)
	verify := authNextCommand(cmd, "verify-email")
	if err != nil {
		if ctx.Err() == nil {
			fmt.Fprintf(in.stderr, "To continue verification for a registered address, run %s. For a forgotten password, run %s.\n",
				verify, authNextCommand(cmd, "recover"))
			if cmd.name == "auth register" {
				fmt.Fprintln(in.stderr, "If your invitation expired, ask the account owner to renew it.")
			}
		}
		return selfServiceResult{}, adminRegistrationError(ctx, in.stderr, stage, err)
	}
	if !verified {
		if cmd.selfService.resend {
			if err := client.requestVerification(ctx); err != nil {
				fmt.Fprintf(in.stderr, "You can use the latest code with %s.\n", verify)
				return selfServiceResult{}, adminRegistrationError(ctx, in.stderr, "Kaname confirmation email request", err)
			}
		}
		code, err := in.read("Code from the Kaname confirmation email", true)
		if err != nil {
			fmt.Fprintf(in.stderr, "Run %s to continue with the code, or add --resend for a new one.\n", verify)
			return selfServiceResult{}, adminRegistrationInputError(ctx, in.stderr, "the confirmation code", err)
		}
		err = client.confirmEmail(ctx, code)
		clear(code)
		if err != nil {
			fmt.Fprintf(in.stderr, "Run %s to check or continue email verification.\n", verify)
			return selfServiceResult{}, adminRegistrationError(ctx, in.stderr, "Kaname email verification", err)
		}
	}
	return selfServiceSignIn(cmd, "verified", "Email verified."), 0
}

func recoverSelfServiceAccess(ctx context.Context, client *kanameAuthClient, cmd command, address string, in selfServiceInput) (selfServiceResult, int) {
	if !cmd.selfService.complete {
		if err := client.requestRecovery(ctx, address); err != nil {
			return selfServiceResult{}, adminRegistrationError(ctx, in.stderr, "Kaname recovery request", err)
		}
		return selfServiceResult{"requested", "If recovery is available for this address, check your email. Use the code with " +
			authNextCommand(cmd, "recover --complete") + "."}, 0
	}
	code, err := in.read("Code from the Kaname recovery email", false)
	if err != nil {
		return selfServiceResult{}, adminRegistrationInputError(ctx, in.stderr, "the recovery code", err)
	}
	defer clear(code)
	password, err := in.newPassword()
	if err != nil {
		return selfServiceResult{}, adminRegistrationInputError(ctx, in.stderr, "the new Kaname password", err)
	}
	verified, err := client.completeRecovery(ctx, address, code, password)
	clear(password)
	if err != nil {
		fmt.Fprintf(in.stderr, "Check the code by repeating %s. For an expired code, request a new one with %s.\n",
			authNextCommand(cmd, "recover --complete"), authNextCommand(cmd, "recover"))
		return selfServiceResult{}, adminRegistrationError(ctx, in.stderr, "Kaname password recovery", err)
	}
	if !verified {
		return selfServiceResult{"recovered", "Password reset. Confirm the address with " + authNextCommand(cmd, "verify-email") + "."}, 0
	}
	return selfServiceSignIn(cmd, "recovered", "Password reset."), 0
}

// The account catalog needs both sessions for the same Kaname subject. The
// JSON contract reports just the next action, while the terminal shows the
// complete sequence in the syntax of the user's current environment.
func selfServiceSignIn(cmd command, status, message string) selfServiceResult {
	if cmd.output == "json" {
		login := authNextCommand(cmd, "login --acr 2")
		if cmd.selfService.attached {
			login = "auth login --acr 2 inside iori admin attach --port PORT console"
		}
		return selfServiceResult{status, message + " Sign in with " + login + "."}
	}
	prefix, suffix := "iori ", profileFlag(cmd)
	if cmd.selfService.attached {
		message += "\nOpen the installed console on the same port with iori admin attach --port PORT console."
		prefix, suffix = "", ""
	}
	return selfServiceResult{status, message + "\nSign in to Iori and the account catalog as the same user, then list your accounts.\n" +
		"  " + prefix + "auth login --acr 2" + suffix + "\n" +
		"  " + prefix + "auth login --registration --acr 2" + suffix + "\n" +
		"  " + prefix + "get accounts" + suffix}
}

func authNextCommand(cmd command, action string) string {
	if cmd.selfService.attached {
		return "iori admin attach --port PORT auth " + action
	}
	return "iori auth " + action + profileFlag(cmd)
}

func profileFlag(cmd command) string {
	if cmd.profile != "default" {
		return " --profile " + cmd.profile
	}
	return ""
}

func (c *kanameAuthClient) loginForVerification(ctx context.Context, email string, password []byte) (bool, error) {
	token, err := c.csrf(ctx, "login")
	if err != nil {
		return false, err
	}
	return c.submitSession(ctx, "login", map[string]string{"email": email, "password": string(password), "csrfToken": token})
}

func (c *kanameAuthClient) requestVerification(ctx context.Context) error {
	token, err := c.csrf(ctx, "verify-email")
	if err != nil {
		return err
	}
	var reply map[string]json.RawMessage
	if err := c.postForm(ctx, "verify-email", map[string]string{"csrfToken": token}, &reply); err != nil {
		return err
	}
	if reply == nil || len(reply) != 0 {
		return errAdminRegistrationResponse
	}
	return nil
}

func (c *kanameAuthClient) requestRecovery(ctx context.Context, email string) error {
	token, err := c.csrf(ctx, "recovery")
	if err != nil {
		return err
	}
	var reply struct {
		NextStep string `json:"nextStep"`
	}
	if err := c.postForm(ctx, "recovery", map[string]string{"email": email, "csrfToken": token}, &reply); err != nil {
		return err
	}
	if reply.NextStep == "" {
		return errAdminRegistrationResponse
	}
	return nil
}

func (c *kanameAuthClient) completeRecovery(ctx context.Context, email string, code, password []byte) (bool, error) {
	token, err := c.csrf(ctx, "recovery-complete")
	if err != nil {
		return false, err
	}
	return c.submitSession(ctx, "recovery/complete", map[string]string{
		"email": email, "code": string(code), "newPassword": string(password), "csrfToken": token,
	})
}
