// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/acrlevel"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ioricred"
)

const (
	authStatusVerified           = "verified"
	authStatusAccountMismatch    = "account-mismatch"
	authStatusAccountClaimAbsent = "account-claim-absent"
)

type authSessionStatus struct {
	Source    string     `json:"source,omitempty"`
	State     string     `json:"state"`
	SubjectID string     `json:"subjectId,omitempty"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	ACR       string     `json:"acr,omitempty"`
	AccountID string     `json:"accountId,omitempty"`

	account string
}

type authStatusResult struct {
	Profile           string            `json:"profile"`
	Verification      string            `json:"verification"`
	ExpectedAccountID string            `json:"expectedAccountId,omitempty"`
	Iori              authSessionStatus `json:"iori"`
	Registration      authSessionStatus `json:"registration"`
	Vault             authSessionStatus `json:"vault"`
	Hint              string            `json:"hint,omitempty"`
}

func runAuthStatus(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	if err := ctx.Err(); err != nil {
		return ioriclient.ExitCode(err)
	}
	path, err := profilePath(cmd.profile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	configured, err := loadProfile(path)
	if err != nil {
		fmt.Fprintf(stderr, "Iori profile %s: %v\n", cmd.profile, err)
		return 2
	}
	verifier, err := configured.verifier()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	primary, err := authStatusPrimary(ctx, cmd.profile, configured, verifier)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	vaultFiles := vaultFileMode()
	result := authStatusResult{
		Profile: cmd.profile, Verification: "local", ExpectedAccountID: cmd.expectedAccount,
		Iori:         primary.forAccount(cmd.expectedAccount),
		Registration: authStatusRegistration(ctx, cmd.profile, configured, primary, vaultFiles).bindTo(primary, cmd.expectedAccount),
		Vault:        authStatusVault(ctx, cmd.profile, configured, primary, vaultFiles).bindTo(primary, cmd.expectedAccount),
	}
	if err := ctx.Err(); err != nil {
		return ioriclient.ExitCode(err)
	}
	exitCode := 0
	if primary.State != authStatusVerified {
		exitCode = 3
		result.Hint = fmt.Sprintf("Run iori auth login --profile %s to sign in.", cmd.profile)
		if primary.Source == "file" {
			result.Hint = "Check IORI_TOKEN_FILE and the trust settings for the selected profile."
		}
	} else if hint := result.accountMismatchHint(); hint != "" {
		exitCode = 3
		result.Hint = hint
	}
	if err := result.write(stdout, cmd.output); err != nil {
		fmt.Fprintln(stderr, "cannot write the Iori auth status")
		return 1
	}
	if cmd.output != "json" {
		if result.Hint != "" {
			fmt.Fprintln(stderr, result.Hint)
		}
		if primary.Source == "browser" && primary.State == authStatusVerified {
			result.writeBrowserLoginHints(stderr)
		}
	}
	return exitCode
}

func (result authStatusResult) accountMismatchHint() string {
	if result.ExpectedAccountID == "" {
		return ""
	}
	var hints []string
	for _, session := range []struct {
		name, flag string
		status     authSessionStatus
	}{{"Iori", "", result.Iori}, {"Registration", "--registration", result.Registration}, {"Vault", "--vault", result.Vault}} {
		if session.status.State != authStatusAccountMismatch {
			continue
		}
		hints = append(hints, describeCredentialAccountMismatch(session.name, session.status.AccountID, result.ExpectedAccountID))
		if session.status.Source == "browser" {
			hints = append(hints, accountLoginInstruction(result.Profile, session.flag, result.ExpectedAccountID))
		} else {
			hints = append(hints, "Use a credential for the requested account with the configured file source.")
		}
	}
	return strings.Join(hints, " ")
}

func accountLoginInstruction(profile, flag, account string) string {
	command := "iori auth login"
	if flag != "" {
		command += " " + flag
	}
	return fmt.Sprintf("Use the Kaname login for account/%s with %s --acr 2 --profile %s. If the account claim still differs, contact the operator about the Kaname session.", account, command, profile)
}

func (result authStatusResult) writeBrowserLoginHints(stderr io.Writer) {
	for _, login := range []struct {
		name, flag string
		status     authSessionStatus
	}{{"Registration", "--registration", result.Registration}, {"Vault", "--vault", result.Vault}} {
		if login.status.Source != "browser" {
			continue
		}
		var reason string
		switch login.status.State {
		case "not-signed-in":
			reason = "has no active login. Sign in when needed with the same Kaname user as the Iori session."
		case "unverified":
			reason = "credentials could not be verified. Sign in again."
		case "subject-mismatch":
			reason = "is signed in as a different Kaname user. Select the same Kaname user as the Iori session."
		case authStatusAccountMismatch:
			if result.ExpectedAccountID != "" {
				continue
			}
			reason = "uses a different account. Select the active account of the Iori session."
		case "account-unverified":
			reason = "has no verified account match. Check the active account in both sessions."
		default:
			continue
		}
		fmt.Fprintf(stderr, "%s %s Run iori auth login %s --acr 2 --profile %s\n",
			login.name, reason, login.flag, result.Profile)
	}
}

func authStatusPrimary(ctx context.Context, name string, configured profile, verifier *ioricred.Verifier) (authSessionStatus, error) {
	if path, file := os.LookupEnv("IORI_TOKEN_FILE"); file {
		credential, err := verifier.VerifiedFileProvider(path)(ctx)
		if err != nil {
			return authSessionStatus{Source: "file", State: "unverified"}, nil
		}
		return summarizeAuthCredential("file", credential), nil
	}
	path, err := credentialPath(name)
	if err != nil {
		return authSessionStatus{}, err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return authSessionStatus{Source: "browser", State: "not-signed-in"}, nil
	}
	verified, err := verifiedStoredCredentialProvider(verifier, configured, path, false)(ctx)
	if err == nil && strings.HasPrefix(verified.Credential.SubjectID, "user:") {
		return summarizeAuthCredential("browser", verified), nil
	}
	// Normal commands also accept legacy raw tokens in the profile's credential slot.
	if errors.Is(err, ioricred.ErrCredential) {
		credential, err := verifier.VerifiedFileProvider(path)(ctx)
		if err == nil {
			return summarizeAuthCredential("profile-token", credential), nil
		}
	}
	return authSessionStatus{Source: "browser", State: "unverified"}, nil
}

func authStatusRegistration(ctx context.Context, name string, configured profile, primary authSessionStatus, vaultFiles bool) authSessionStatus {
	if configured.Registration == nil {
		return authSessionStatus{State: "not-configured"}
	}
	if primary.Source == "file" || vaultFiles {
		return authSessionStatus{Source: "browser", State: "disabled-in-file-mode"}
	}
	if primary.Source != "browser" || primary.State != authStatusVerified {
		return authSessionStatus{Source: "browser", State: "browser-login-required"}
	}
	registration, err := configured.registrationLoginProfile()
	if err != nil {
		return authSessionStatus{Source: "browser", State: "invalid-configuration"}
	}
	path, err := registrationCredentialPath(name)
	return authStatusBrowserSession(ctx, registration, path, err, registrationACR)
}

func authStatusVault(ctx context.Context, name string, configured profile, primary authSessionStatus, vaultFiles bool) authSessionStatus {
	if vaultFiles {
		provider, err := configured.verifiedVaultFileProvider()
		if err != nil {
			return authSessionStatus{Source: "file", State: "invalid-configuration"}
		}
		credential, err := provider(ctx)
		if err != nil {
			return authSessionStatus{Source: "file", State: "unverified"}
		}
		return summarizeAuthCredential("file", credential)
	}
	if configured.Vault == nil {
		return authSessionStatus{State: "not-configured"}
	}
	if primary.Source == "file" {
		return authSessionStatus{Source: "browser", State: "disabled-in-file-mode"}
	}
	if primary.Source != "browser" || primary.State != authStatusVerified {
		return authSessionStatus{Source: "browser", State: "browser-login-required"}
	}
	vault, err := configured.vaultLoginProfile()
	if err != nil {
		return authSessionStatus{Source: "browser", State: "invalid-configuration"}
	}
	path, err := vaultCredentialPath(name)
	return authStatusBrowserSession(ctx, vault, path, err, "")
}

func authStatusBrowserSession(ctx context.Context, configured profile, path string, pathErr error, minACR string) authSessionStatus {
	if pathErr != nil {
		return authSessionStatus{Source: "browser", State: "invalid-configuration"}
	}
	verifier, err := configured.verifier()
	if err != nil {
		return authSessionStatus{Source: "browser", State: "invalid-configuration"}
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return authSessionStatus{Source: "browser", State: "not-signed-in"}
	}
	verified, err := verifiedStoredCredentialProvider(verifier, configured, path, false)(ctx)
	if err != nil || !acrlevel.Satisfies(verified.ACR, minACR) || !directKanameAudience(verified.Credential.Bearer, configured.Audience) {
		return authSessionStatus{Source: "browser", State: "unverified"}
	}
	return summarizeAuthCredential("browser", verified)
}

func summarizeAuthCredential(source string, verified ioricred.Verified) authSessionStatus {
	expiry := verified.ExpiresAt.UTC()
	// Keep legacy claims for session comparison. Only display a canonical Kaname ID.
	return authSessionStatus{Source: source, State: authStatusVerified,
		SubjectID: verified.Credential.SubjectID, ExpiresAt: &expiry, ACR: verified.ACR, AccountID: canonicalAccountClaim(verified.ActiveAccount), account: verified.ActiveAccount}
}

func canonicalAccountClaim(claim string) string {
	if !ids.IsValid(claim, "acc") {
		return ""
	}
	return claim
}

func (status authSessionStatus) forAccount(expected string) authSessionStatus {
	if expected == "" || status.State != authStatusVerified {
		return status
	}
	switch {
	case status.account == "":
		status.State = authStatusAccountClaimAbsent
	case status.account != expected:
		status.State = authStatusAccountMismatch
	}
	return status
}

func (status authSessionStatus) bindTo(primary authSessionStatus, expectedAccount string) authSessionStatus {
	if status.State != authStatusVerified {
		return status
	}
	if primary.State != authStatusVerified {
		return authSessionStatus{Source: status.Source, State: "primary-login-required"}
	}
	if status.SubjectID != primary.SubjectID {
		return authSessionStatus{Source: status.Source, State: "subject-mismatch"}
	}
	if expectedAccount != "" {
		return status.forAccount(expectedAccount)
	}
	if status.account != primary.account {
		if status.account == "" || primary.account == "" {
			return authSessionStatus{Source: status.Source, State: "account-unverified"}
		}
		return authSessionStatus{Source: status.Source, State: authStatusAccountMismatch, AccountID: status.AccountID}
	}
	return status
}

func (result authStatusResult) write(stdout io.Writer, format string) error {
	if format == "json" {
		return json.NewEncoder(stdout).Encode(result)
	}
	table := resourceTable{header: []string{"PROFILE", "SESSION", "SOURCE", "LOCAL STATUS", "SUBJECT", "ACCOUNT", "EXPIRES AT (UTC)", "ACR"}}
	if result.ExpectedAccountID != "" {
		table.header = append(table.header, "EXPECTED ACCOUNT")
	}
	for _, item := range []struct {
		name   string
		status authSessionStatus
	}{{"Iori", result.Iori}, {"Registration", result.Registration}, {"Vault", result.Vault}} {
		var expiry string
		if item.status.ExpiresAt != nil {
			expiry = item.status.ExpiresAt.Format(time.RFC3339)
		}
		row := []string{result.Profile, item.name, item.status.Source, item.status.State, item.status.SubjectID, item.status.AccountID, expiry, item.status.ACR}
		if result.ExpectedAccountID != "" {
			row = append(row, result.ExpectedAccountID)
		}
		table.add(row...)
	}
	return table.write(stdout, format)
}
