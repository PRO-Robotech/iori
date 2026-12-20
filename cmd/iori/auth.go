// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/acrlevel"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ioricred"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

type loginOptions struct {
	acr          string
	callbackPort uint16
	noBrowser    bool
	vault        bool
	registration bool
}

var errLoginCallbackRequiresNoBrowser = errors.New("Iori login --callback-port requires --no-browser")

type profileOptions struct {
	apiURL, portalURL, caFile, trustFile string
}

type storedCredential struct {
	APIOrigin    string    `json:"apiOrigin"`
	PortalOrigin string    `json:"portalOrigin"`
	AccessToken  string    `json:"accessToken"`
	SubjectID    string    `json:"subjectId"`
	ClientID     string    `json:"clientId"`
	ExpiresAt    time.Time `json:"expiresAt"`
}

func parseProfileCommand(cmd *command, flags *commandFlags, args []string) (command, error) {
	if cmd.name == "auth login" {
		flags.StringVar(&cmd.login.acr, "acr", "", "minimum Kaname authentication level")
		flags.BoolVar(&cmd.login.noBrowser, "no-browser", false, "display the login URL without opening a browser")
		flags.Func("callback-port", "fixed 127.0.0.1 callback port for --no-browser (1..65535)", func(value string) error {
			port, err := strconv.ParseUint(value, 10, 16)
			if err != nil || port == 0 || strconv.FormatUint(port, 10) != value {
				return errors.New("expected a decimal port from 1 through 65535")
			}
			cmd.login.callbackPort = uint16(port)
			return nil
		})
		flags.BoolVar(&cmd.login.vault, "vault", false, "save the separate Vault-audience credential")
		flags.BoolVar(&cmd.login.registration, "registration", false, "save the separate Kaname registration credential")
	} else {
		if len(args) == 0 {
			return *cmd, flags.argumentError("profile set requires a profile name")
		}
		if args[0] == "--help" || args[0] == "-h" {
			return *cmd, flag.ErrHelp
		}
		if startsFlag(args[0]) {
			return *cmd, flags.argumentError("profile set requires a profile name before the flags")
		}
		cmd.profile, args = args[0], args[1:]
		flags.StringVar(&cmd.profileUpdate.apiURL, "api-url", "", "Iori API HTTPS origin")
		flags.StringVar(&cmd.profileUpdate.portalURL, "portal-url", "", "Iori portal HTTPS origin")
		flags.StringVar(&cmd.profileUpdate.caFile, "ca-file", "", "trusted TLS CA PEM")
		flags.StringVar(&cmd.profileUpdate.trustFile, "trust-file", "", "operator-supplied Kaname trust profile JSON")
	}
	if err := flags.parse(args); err != nil {
		return *cmd, err
	}
	if err := flags.validateOutput(cmd.output, "json"); err != nil {
		return *cmd, err
	}
	if !profileName.MatchString(cmd.profile) {
		return *cmd, flags.argumentError("invalid Iori profile name")
	}
	var invalid bool
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "acr":
			invalid = invalid || acrlevel.Rank(cmd.login.acr) == 0
		case "api-url", "portal-url", "ca-file", "trust-file":
			invalid = invalid || f.Value.String() == ""
		case "profile":
			invalid = invalid || cmd.name == "profile set"
		}
	})
	if cmd.login.registration {
		if cmd.login.acr == "" {
			cmd.login.acr = registrationACR
		}
		invalid = invalid || cmd.login.vault || !acrlevel.Satisfies(cmd.login.acr, registrationACR)
	}
	if cmd.name == "profile set" {
		options := cmd.profileUpdate
		api, portal := options.apiURL != "", options.portalURL != ""
		invalid = invalid || api != portal || (!api && options.trustFile == "")
	}
	if invalid {
		return *cmd, flags.argumentError("invalid " + cmd.name + " options")
	}
	if cmd.login.callbackPort != 0 && !cmd.login.noBrowser {
		return *cmd, errLoginCallbackRequiresNoBrowser
	}
	return *cmd, nil
}

func runProfileSet(cmd command, stdout, stderr io.Writer) int {
	if err := saveProfile(cmd.profile, cmd.profileUpdate); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	return writeProfileSuccess(stdout, stderr, cmd.profile, time.Time{})
}

func saveProfile(name string, options profileOptions) error {
	path, err := profilePath(name)
	if err != nil {
		return err
	}
	source := path
	if options.trustFile != "" {
		source, err = filepath.Abs(options.trustFile)
		if err != nil {
			return errors.New("invalid Iori operator trust file path")
		}
	}
	configured, err := loadProfile(source)
	if err != nil {
		return errors.New("Iori profile set requires an operator trust profile in --trust-file or the existing profile")
	}
	api, portal := options.apiURL, options.portalURL
	if api == "" && portal == "" && options.trustFile != "" {
		api, portal = configured.APIURL, configured.PortalURL
	}
	configured.APIURL, configured.PortalURL, err = profileOrigins(api, portal)
	if err != nil {
		return err
	}
	if options.caFile != "" {
		configured.CAFile, err = filepath.Abs(options.caFile)
		if err != nil {
			return errors.New("invalid Iori CA file path")
		}
	}
	raw, err := json.Marshal(configured)
	if err != nil || len(raw) > ioricred.MaxProfileBytes {
		return errors.New("Iori profile exceeds the supported size limit after resolving trust paths")
	}
	if _, err := configured.verifier(); err != nil {
		return err
	}
	if configured.Vault != nil {
		vault, err := configured.vaultLoginProfile()
		if err != nil {
			return err
		}
		if _, err := vault.verifier(); err != nil {
			return err
		}
	}
	if configured.Registration != nil {
		registration, err := configured.registrationLoginProfile()
		if err != nil {
			return err
		}
		if _, err := registration.verifier(); err != nil {
			return err
		}
	}
	transport, err := ioriclient.NewSingleExchangeTransport(configured.CAFile)
	if err != nil {
		return err
	}
	transport.CloseIdleConnections()
	if trustedfile.WritePrivate(path, raw) != nil {
		return errors.New("cannot save the trusted Iori profile")
	}
	return nil
}

func runAuthLogin(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	if _, automatic := os.LookupEnv("IORI_TOKEN_FILE"); automatic {
		fmt.Fprintln(stderr, "Iori interactive login is unavailable while IORI_TOKEN_FILE selects a credential")
		return 2
	}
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
	if cmd.login.vault {
		return runVaultLogin(ctx, cmd, configured, stdout, stderr)
	}
	if cmd.login.registration {
		return runRegistrationLogin(ctx, cmd, configured, stdout, stderr)
	}
	path, err = credentialPath(cmd.profile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	credential, err := browserLogin(ctx, configured, cmd.login, stderr)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ioriclient.ExitCode(err)
	}
	return writeLoginCredential(stdout, stderr, cmd.profile, path, credential)
}

func runVaultLogin(ctx context.Context, cmd command, primary profile, stdout, stderr io.Writer) int {
	if vaultFileMode() {
		fmt.Fprintln(stderr, "Iori Vault browser login is unavailable while IORI_VAULT_* selects a file credential")
		return 2
	}
	vault, err := primary.vaultLoginProfile()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	path, err := vaultCredentialPath(cmd.profile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	return runBoundBrowserLogin(ctx, cmd, primary, vault, path, "Vault", stdout, stderr)
}

func runBoundBrowserLogin(ctx context.Context, cmd command, primary, secondary profile, path, purpose string, stdout, stderr io.Writer) int {
	primaryPath, err := credentialPath(cmd.profile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	verification, err := primary.verifier()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	source := storedCredentialProvider(verification, primary, primaryPath, false)
	initial, err := source(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ioriclient.ExitCode(ctx.Err())
		}
		fmt.Fprintf(stderr, "Iori %s login requires a current Iori browser login for this profile\n", purpose)
		return 3
	}
	credential, err := browserLogin(ctx, secondary, cmd.login, stderr)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		if errors.Is(err, errPortalIdentity) {
			return 3
		}
		return ioriclient.ExitCode(err)
	}
	current, err := source(ctx)
	if ctx.Err() != nil {
		return ioriclient.ExitCode(ctx.Err())
	}
	if err != nil || credentialActor(current) != credentialActor(initial) || credential.SubjectID != current.SubjectID {
		fmt.Fprintf(stderr, "Iori %s login requires the same Kaname user as the current Iori browser login\n", purpose)
		return 3
	}
	return writeLoginCredential(stdout, stderr, cmd.profile, path, credential)
}

func writeLoginCredential(stdout, stderr io.Writer, name, path string, credential storedCredential) int {
	raw, err := json.Marshal(credential)
	defer clear(raw)
	if err != nil || trustedfile.WritePrivate(path, raw) != nil {
		fmt.Fprintln(stderr, "cannot save the protected Iori credential")
		return 1
	}
	return writeProfileSuccess(stdout, stderr, name, credential.ExpiresAt)
}

func storedCredentialProvider(v *ioricred.Verifier, configured profile, path string, allowLegacyToken bool) ioriclient.CredentialProvider {
	source := verifiedStoredCredentialProvider(v, configured, path, allowLegacyToken)
	return func(ctx context.Context) (ioriclient.Credential, error) {
		verified, err := source(ctx)
		if err == nil && !registrationAccountMatches(ctx, verified.ActiveAccount) {
			return ioriclient.Credential{}, ioricred.ErrCredential
		}
		return verified.Credential, err
	}
}

func verifiedStoredCredentialProvider(v *ioricred.Verifier, configured profile, path string, allowLegacyToken bool) func(context.Context) (ioricred.Verified, error) {
	apiOrigin, portalOrigin, originErr := profileOrigins(configured.APIURL, configured.PortalURL)
	return func(ctx context.Context) (ioricred.Verified, error) {
		if err := ctx.Err(); err != nil {
			return ioricred.Verified{}, err
		}
		raw, err := trustedfile.Read(path, 20<<10, true)
		if err != nil {
			return ioricred.Verified{}, ioricred.ErrTokenFile
		}
		defer clear(raw)
		if err := ctx.Err(); err != nil {
			return ioricred.Verified{}, err
		}
		if len(raw) == 0 || raw[0] != '{' {
			if !allowLegacyToken {
				return ioricred.Verified{}, ioricred.ErrCredential
			}
			token, newline := bytes.CutSuffix(raw, []byte("\n"))
			if newline {
				token = bytes.TrimSuffix(token, []byte("\r"))
			}
			return v.Verify(string(token))
		}
		var saved storedCredential
		if originErr != nil || !decodePortalJSON(raw, &saved, "apiOrigin", "portalOrigin", "accessToken", "subjectId", "clientId", "expiresAt") ||
			saved.APIOrigin != apiOrigin || saved.PortalOrigin != portalOrigin {
			return ioricred.Verified{}, ioricred.ErrCredential
		}
		verified, err := v.Verify(saved.AccessToken)
		if err != nil || verified.Credential.SubjectID != saved.SubjectID || verified.Credential.ClientID != saved.ClientID ||
			verified.Credential.ClientID != configured.PortalClientID || !verified.ExpiresAt.Equal(saved.ExpiresAt) {
			return ioricred.Verified{}, ioricred.ErrCredential
		}
		return verified, nil
	}
}

func profileOrigins(apiURL, portalURL string) (string, string, error) {
	apiOrigin, err := ioriclient.NormalizeOrigin(apiURL)
	if err != nil {
		return "", "", err
	}
	portalOrigin, err := ioriclient.NormalizeOrigin(portalURL)
	if err != nil {
		return "", "", errors.New("Iori portal requires an HTTPS origin")
	}
	return apiOrigin, portalOrigin, nil
}

func writeProfileSuccess(stdout, stderr io.Writer, name string, expires time.Time) int {
	var expiry *time.Time
	if !expires.IsZero() {
		expiry = &expires
	}
	if err := json.NewEncoder(stdout).Encode(struct {
		Profile   string     `json:"profile"`
		ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	}{Profile: name, ExpiresAt: expiry}); err != nil {
		fmt.Fprintln(stderr, "cannot write the Iori response")
		return 1
	}
	return 0
}

func writeRequestError(stderr io.Writer, meta ioriclient.ResponseMeta, err error) {
	fmt.Fprintln(stderr, err)
	var remote *ioriclient.APIError
	if errors.As(err, &remote) && remote.Reason == "DATABASE_REQUESTS_IMMUTABLE" && len(remote.FieldViolations) == 1 {
		switch field := remote.FieldViolations[0].Field; field {
		case "/databaseRequests", "/spec/databaseRequests":
			fmt.Fprintf(stderr, "%s violates the database order contract. Keep all previously accepted request IDs and classes, then validate the spec again.\n", field)
		}
	}
	if meta.RequestID != "" {
		fmt.Fprintln(stderr, "Iori request ID", meta.RequestID)
	}
	if meta.Challenge.Kind == ioriclient.ChallengeInsufficientACR {
		var levels []string
		for _, level := range meta.Challenge.ACRValues {
			if acrlevel.Rank(level) > 0 {
				levels = append(levels, level)
			}
		}
		if len(levels) != 0 {
			fmt.Fprintf(stderr, "Use iori auth login --acr ACR with one of these ACR values: %s\n", strings.Join(levels, ", "))
		}
	}
}
