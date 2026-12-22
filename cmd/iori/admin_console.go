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
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const (
	adminWorkRoot     = "/work"
	adminJWKSURL      = "https://kaname-internal.prt-kaname.svc.cluster.local:9097/.well-known/kaname/jwks.json"
	adminConsoleUsage = "Usage: iori admin console\nUse regular Iori commands with or without the iori prefix. Use put NAME to enter a file, help for commands and exit to erase the session."
)

var errAdminTrust = errors.New("cannot verify the installed Kaname and Iori login profiles")

// Only the init container mounts the volume root. The console receives its
// private subdirectory, owned by the unprivileged UID, as a separate mount.
func prepareAdminWorkspace(root string) error {
	path := filepath.Join(root, "private")
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return trustedfile.ErrUnsafe
	}
	return nil
}

// The JWKS endpoint is internal-only. Its TLS roots are independent of those
// for the public gateway. Never forward a bearer, cookie or client certificate.
func adminSigningKeys(ctx context.Context, endpoint, caFile string) ([]byte, error) {
	const limit = 16 << 10
	if caFile == "" {
		return nil, errAdminTrust
	}
	transport, err := ioriclient.NewSingleExchangeTransport(caFile)
	if err != nil {
		return nil, errAdminTrust
	}
	defer transport.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.User != nil {
		return nil, errAdminTrust
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	res, err := transport.RoundTrip(req)
	if err != nil {
		return nil, errAdminTrust
	}
	defer res.Body.Close()
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || (media != "application/json" && media != "application/jwk-set+json") ||
		res.StatusCode != http.StatusOK || res.ContentLength > limit {
		return nil, errAdminTrust
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(raw) == 0 || len(raw) > limit {
		return nil, errAdminTrust
	}
	return raw, nil
}

func adminLoginProfile(ctx context.Context, endpoint string) (profile, error) {
	get := func(key string) string { return os.Getenv("IORI_ADMIN_" + key) }
	p := profile{
		APIURL: get("PRIMARY_ORIGIN"), PortalURL: get("PRIMARY_ORIGIN"),
		CAFile: get("CA_FILE"), Issuer: get("KANAME_ORIGIN"),
		Audience: get("PRIMARY_AUDIENCE"), PortalClientID: get("PRIMARY_CLIENT_ID"),
		Vault: &vaultProfile{PortalURL: get("VAULT_ORIGIN"), PortalClientID: get("VAULT_CLIENT_ID"), Audience: get("VAULT_AUDIENCE")},
		Registration: &registrationProfile{PortalURL: get("REGISTRATION_ORIGIN"), PortalClientID: get("REGISTRATION_CLIENT_ID"),
			GrantAccounts: ioriclient.ProjectGrantAccounts{ReaderID: get("READER_ID"), ControllerID: get("CONTROLLER_ID")},
			WorkloadFederation: &workloadFederationProfile{ClusterID: get("CLUSTER_ID"), OIDCIssuer: get("OIDC_ISSUER"),
				PublicKeyFile: get("OIDC_PUBLIC_KEY_FILE"), VaultAudience: get("WORKLOAD_AUDIENCE"), TTLSeconds: 2592000}},
	}
	if p.CAFile == "" {
		return profile{}, errAdminTrust
	}
	t, err := ioriclient.NewSingleExchangeTransport(p.CAFile)
	if err != nil {
		return profile{}, errAdminTrust
	}
	t.CloseIdleConnections()
	if _, err = newWorkloadIdentityRegistration(p, nil); err != nil {
		return profile{}, errAdminTrust
	}
	p.KanameJWKS, err = adminSigningKeys(ctx, endpoint, get("KANAME_CA_FILE"))
	if err != nil {
		return profile{}, err
	}
	registration, regErr := p.registrationLoginProfile()
	vault, vaultErr := p.vaultLoginProfile()
	if regErr != nil || vaultErr != nil {
		return profile{}, errAdminTrust
	}
	for _, candidate := range []profile{p, registration, vault} {
		if _, err := candidate.verifier(); err != nil {
			return profile{}, errAdminTrust
		}
	}
	return p, nil
}

func runAdminConsole(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(stdout, adminConsoleUsage)
		return 0
	}
	if len(args) != 0 || stdin == nil {
		fmt.Fprintln(stderr, adminConsoleUsage)
		return 2
	}
	p, err := adminLoginProfile(ctx, adminJWKSURL)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 3
	}
	root := adminWorkRoot
	if workspace := adminTunnelWorkspace(ctx); workspace != "" {
		root = workspace
	}
	return adminSession(ctx, root, p, stdin, stdout, stderr)
}

// Each exec runs one process and owns a fresh profile. The long-lived Pod
// process does not inherit the session directory or any user credentials.
func adminSession(ctx context.Context, root string, p profile, stdin io.Reader, stdout, stderr io.Writer) (exit int) {
	unavailable := func() int {
		fmt.Fprintln(stderr, "Private Iori console workspace unavailable.")
		return 3
	}
	session, err := os.MkdirTemp(root, "session-")
	if err != nil {
		return unavailable()
	}
	defer func() {
		if os.RemoveAll(session) != nil {
			fmt.Fprintln(stderr, "Cannot remove the private Iori console workspace.")
			exit = 3
		}
	}()
	cwd, err := os.Getwd()
	if err != nil || os.Chdir(session) != nil {
		return unavailable()
	}
	defer os.Chdir(cwd)
	for name, value := range map[string]string{"XDG_CONFIG_HOME": session, "XDG_STATE_HOME": session, "IORI_PROFILE": "default"} {
		prior, set := os.LookupEnv(name)
		if err := os.Setenv(name, value); err != nil {
			return unavailable()
		}
		if set {
			defer os.Setenv(name, prior)
		} else {
			defer os.Unsetenv(name)
		}
	}
	if _, provided := os.LookupEnv("IORI_TOKEN_FILE"); provided || vaultFileMode() {
		return unavailable()
	}
	path, pathErr := profilePath("default")
	raw, err := json.Marshal(p)
	if err != nil || pathErr != nil || trustedfile.WritePrivate(path, raw) != nil {
		return unavailable()
	}
	attached := adminTunnelWorkspace(ctx) != ""
	mode := consoleHelp
	if attached {
		mode = attachedConsoleHelp
		ctx = context.WithValue(ctx, adminTunnelWorkspaceKey{}, session)
	} else if file, ok := stdin.(*os.File); ok {
		if info, err := file.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			ctx = context.WithValue(ctx, reservationGuidanceKey{}, true)
		}
	}
	ctx = context.WithValue(ctx, vaultRecoveryPolicyKey{}, adminVaultRecovery)
	if image := os.Getenv("IORI_ADMIN_NOTES_IMAGE"); image != "" {
		ctx = context.WithValue(ctx, adminNotesImageKey{}, image)
	}
	fmt.Fprintln(stderr, adminConsoleUsage)
	input := bufio.NewReaderSize(stdin, 16<<10)
	requestInput, _ := ctx.Value(adminConsoleInputKey{}).(func(string) error)
	for ctx.Err() == nil {
		if requestInput == nil {
			fmt.Fprint(stderr, "iori> ")
		} else if requestInput(adminConsoleCommandFrame) != nil {
			return 3
		}
		line, err := input.ReadSlice('\n')
		if err != nil && !(err == io.EOF && len(line) > 0) {
			if err == io.EOF {
				return exit
			}
			fmt.Fprintln(stderr, "Invalid Iori command line.")
			return 2
		}
		args := strings.Fields(string(line))
		if len(args) == 0 {
			continue
		}
		// Commands copied from the regular CLI follow the same allowlist
		// and attached-session checks as commands typed at this prompt.
		if len(args) > 1 && args[0] == "iori" {
			args = args[1:]
		}
		switch args[0] {
		case "version", "--version":
			exit = runVersion(args[1:], mode, stdout, stderr)
		case "exit":
			return exit
		case "help", "--help", "-h":
			if len(args) > 1 {
				switch args[1] {
				case "project":
					if len(args) > 2 && (args[2] == "create" || args[2] == "status") {
						exit = showHelp(args[1:], mode, stdout, stderr)
						continue
					}
					fmt.Fprintln(stdout, adminProjectUsage)
					exit = 0
				case "workload", "web":
					if !attached {
						fmt.Fprintln(stderr, "This command requires iori admin attach console.")
						exit = 2
						continue
					}
					if args[1] == "workload" {
						fmt.Fprintln(stdout, adminWorkloadUsage)
					} else {
						fmt.Fprintln(stdout, adminWebUsage)
					}
					exit = 0
				default:
					exit = showHelp(args[1:], mode, stdout, stderr)
				}
				continue
			}
			fmt.Fprintln(stdout, adminProjectUsage)
			if attached {
				fmt.Fprintln(stdout, adminWorkloadUsage)
				fmt.Fprintln(stdout, adminWebUsage)
			}
			exit = showHelp(nil, mode, stdout, stderr)
		case "web":
			if !attached {
				fmt.Fprintln(stderr, "Web commands require iori admin attach console.")
				exit = 2
				continue
			}
			webArgs, ok := adminWebConsoleArgs(string(line), args[1:])
			if !ok {
				fmt.Fprintln(stderr, adminWebUsage)
				exit = 2
				continue
			}
			exit = runAdminWeb(ctx, webArgs, stdout, stderr)
		case "project":
			if len(args) < 2 || (args[1] != "create" && args[1] != "status") {
				exit = runAdminProject(ctx, args[1:], stdout, stderr)
			} else if attached {
				exit = runAttachedAdminCommand(ctx, args, stdout, stderr)
			} else {
				exit = runStandardCommand(ctx, args, mode, stdout, stderr)
			}
		case "workload":
			if !attached {
				fmt.Fprintln(stderr, "Workload commands require iori admin attach console.")
				exit = 2
				continue
			}
			exit = runAdminWorkload(ctx, p, args[1:], stdout, stderr)
		case "put":
			if len(args) != 2 || !profileName.MatchString(args[1]) || args[1] == "iori" {
				fmt.Fprintln(stderr, "Specify a new file name in this session.")
				exit = 2
				continue
			}
			// Only a complete private frame, including the terminating dot,
			// may return to command mode after a rejected put.
			switch adminPut(ctx, stdin, input, filepath.Join(session, args[1]), stderr) {
			case nil:
				exit = 0
			case errAdminPutEmpty:
				fmt.Fprintln(stderr, "No file created. Run put NAME again and enter the contents before the final dot.")
				exit = 2
			case errAdminPutExists:
				fmt.Fprintln(stderr, "The existing file was kept. Run put with a new name and use that name in the next command.")
				exit = 2
			default:
				fmt.Fprintln(stderr, "Could not create the requested private file. Closing the session.")
				return 3
			}
		case "logs":
			if !attached {
				exit = runStandardCommand(ctx, args, mode, stdout, stderr)
				continue
			}
			if requestInput == nil {
				exit = runAttachedAdminCommand(ctx, args, stdout, stderr)
				continue
			}
			logInput := &adminLogFollowInput{input: input, request: requestInput}
			logContext := context.WithValue(ctx, adminLogFollowKey{}, logInput)
			exit = runAttachedAdminCommand(logContext, args, stdout, stderr)
			if logInput.invalid {
				return 3
			}
		case "audit":
			if len(args) < 2 || args[1] != "list" {
				fmt.Fprintln(stderr, "Use audit list --env ID.")
				exit = 2
				continue
			}
			fallthrough
		case "get", "events", "describe", "wait", "top", "account", "member", "grant", "auth", "context", "app", "env", "create", "copy", "delete", "spec", "operation", "status", "deploy", "apply", "rollback", "promote", "stop", "start", "resume", "secret", "config", "image", "database":
			if attached {
				exit = runAttachedAdminCommand(ctx, args, stdout, stderr)
			} else {
				exit = runStandardCommand(ctx, args, mode, stdout, stderr)
			}
		default:
			fmt.Fprintln(stderr, "Unknown console command. Use help for the Iori commands.")
			exit = 2
		}
	}
	return 130
}

var (
	errAdminPutEmpty  = errors.New("empty private file")
	errAdminPutExists = errors.New("private file already exists")
)

func adminPut(ctx context.Context, stdin io.Reader, input *bufio.Reader, path string, stderr io.Writer) (err error) {
	const maxBytes = 256 << 10
	guarded, restore, err := protectAdminRegistrationInput(ctx, stdin)
	if err != nil {
		return err
	}
	if restore != nil {
		defer func() {
			if restoreErr := restore(); restoreErr != nil {
				err = errors.Join(err, restoreErr)
			}
		}()
		input = bufio.NewReaderSize(guarded, 4096)
	}
	fmt.Fprintln(stderr, "Enter file contents. Finish with a single dot on its own line.")
	var data []byte
	defer func() { clear(data) }()
	requestInput, _ := ctx.Value(adminConsoleInputKey{}).(func(string) error)
	continuation := false
	for ctx.Err() == nil {
		if requestInput != nil && !continuation {
			if err := requestInput(adminConsolePrivateFrame); err != nil {
				return err
			}
		}
		line, err := input.ReadSlice('\n')
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			clear(line)
			return err
		}
		if !continuation && (bytes.Equal(line, []byte(".\n")) || bytes.Equal(line, []byte(".\r\n"))) {
			if len(data) == 0 {
				return errAdminPutEmpty
			}
			if err := trustedfile.CreatePrivate(path, data); err != nil {
				if err == trustedfile.ErrExists {
					return errAdminPutExists
				}
				return err
			}
			return nil
		}
		continuation = errors.Is(err, bufio.ErrBufferFull)
		if len(data)+len(line) > maxBytes {
			clear(line)
			return io.ErrShortBuffer
		}
		data = append(data, line...)
		clear(line)
	}
	return ctx.Err()
}
