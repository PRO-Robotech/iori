// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCLIFlagDiagnostics(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("IORI_PROFILE", "unused-profile")
	const hidden = "fixture-sensitive"
	const unsafe = "\n\x1b[2J\u202e" + hidden
	for _, tc := range []struct {
		name string
		args []string
		want string
		help string
	}{
		{"required env", []string{"status", "--revision", "3"}, "missing required flag --env", "status"},
		{"unknown deploy flag", []string{"deploy", "--env", hidden, "--wat", "--spec", "spec.yaml"}, "unknown flag", "deploy"},
		{"unsupported deploy output", []string{"deploy", "--env", hidden, "-o", "wide", "--spec", "spec.yaml"}, "Choose -o json", "deploy"},
		{"missing flag value", []string{"status", "--env", "--watch"}, "flag --env requires a value", "status"},
		{"missing flag value before help", []string{"status", "--env", "-h"}, "flag --env requires a value", "status"},
		{"missing flag value before terminator", []string{"status", "--env", "--", hidden}, "flag --env requires a value", "status"},
		{"two status targets", []string{"status", "env/" + logEnvironment, "--env=" + unsafe}, "use either a positional environment reference or --env", "status"},
		{"explicit empty status flag with positional target", []string{"status", "--env=", "env", logEnvironment}, "use either a positional environment reference or --env", "status"},
		{"wrong kind in status", []string{"status", "app/" + logEnvironment}, "specify one environment", "status"},
		{"nested status reference", []string{"status", "--env", "env/" + logEnvironment + "/" + unsafe}, "specify one environment", "status"},
		{"extra status target", []string{"status", "env/" + logEnvironment, unsafe}, "specify one environment", "status"},
		{"unknown flag with sensitive value", []string{"spec", "show", "--wat=" + unsafe}, "unknown flag", "spec show"},
		{"unknown subcommand with sensitive value", []string{"spec", unsafe}, "unknown Iori subcommand", "spec"},
		{"unsafe flag name", []string{"spec", "show", "--wat" + unsafe}, "unknown flag", "spec show"},
		{"sensitive flag name", []string{"spec", "show", "--" + hidden}, "unknown flag", "spec show"},
		{"invalid duration", []string{"status", "--timeout=" + unsafe}, "invalid value for --timeout", "status"},
		{"invalid boolean", []string{"status", "--watch=" + unsafe}, "invalid value for --watch", "status"},
		{"unsupported output with sensitive value", []string{"get", "accounts", "--output=" + unsafe}, "Choose -o table, -o wide, -o name, -o json", "get"},
		{"interspersed get flag", []string{"get", "env", logEnvironment, "--profile", "--wat"}, "flag --profile requires a value", "get"},
		{"describe help path", []string{"describe", "env", logEnvironment, "--wat=" + unsafe}, "unknown flag", "describe"},
		{"describe output formats", []string{"describe", "env", logEnvironment, "-o", "name"}, "Choose -o table, -o json", "describe"},
		{"get does not resume flags after terminator", []string{"get", "--", "env", logEnvironment, "--help"}, "at most one ID", "get"},
		{"flags only after terminator", []string{"deploy", "--", "--wat=" + unsafe}, "unexpected positional argument", "deploy"},
		{"signed duration reaches range check", []string{"status", "--env", hidden, "--timeout", "-1m"}, "--timeout must be nonnegative", "status"},
		{"signed integer reaches range check", []string{"spec", "history", "--env", hidden, "--page-size", "-1"}, "--page-size must be from 0 to 100", "spec history"},
		{"repeated single-value flag", []string{"project", "create", "--name", "first", "--name=" + unsafe}, "invalid value for --name", "project create"},
		{"auth flag", []string{"auth", "login", "--callback-port=" + unsafe}, "invalid value for --callback-port", "auth login"},
		{"admin register flag", []string{"admin", "register", "--email", "--wat=" + unsafe}, "flag --email requires a value", "admin register"},
		{"admin close flag", []string{"admin", "vault-intent", "close", "--wat=" + unsafe}, "unknown flag", "admin vault-intent close"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), tc.args, &stdout, &stderr)
			message := stderr.String()
			if code != 2 || stdout.Len() != 0 || !strings.Contains(message, tc.want) ||
				!strings.Contains(message, "iori "+tc.help+" --help") {
				t.Fatalf("exit = %d, stdout = %q, stderr = %q", code, stdout.String(), message)
			}
			if strings.Contains(message, hidden) || strings.ContainsAny(message, "\x1b\u202e") || strings.Count(message, "\n") != 1 {
				t.Fatalf("stderr exposed a value or unsafe character: %q", message)
			}
		})
	}
}

func TestStatusSelectorsKeepExactRevisionAndWatchOptions(t *testing.T) {
	for _, target := range []string{
		"env/" + logEnvironment,
		"env " + logEnvironment,
		"--env env/" + logEnvironment,
		"--env " + logEnvironment,
	} {
		args := strings.Fields("status --revision 17 " + target + " --profile selected --watch --timeout 90s -o wide")
		cmd, err := parseCommand(args)
		if err != nil || cmd.envID != logEnvironment || cmd.revision != "17" || cmd.profile != "selected" ||
			!cmd.watch || cmd.timeout != 90*time.Second || cmd.output != "wide" {
			t.Fatalf("%q parsed as %+v, error = %v", args, cmd, err)
		}
	}
}

func TestResourceFlagsRejectInvalidReferences(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", directory)
	intent := filepath.Join(directory, "intent.json")
	const env = "env/" + logEnvironment
	const secret = "secret/" + vaultReadTestSecret
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"wrong kind", []string{"audit", "list", "--env", "app/" + logEnvironment}, "invalid Iori environment ID"},
		{"nested environment", []string{"deploy", "--env", "env/" + env, "--spec", "missing", "--intent-file", intent}, "invalid Iori environment ID"},
		{"empty environment", []string{"logs", "db", "--env", "env/", "--database", "orders-db"}, "invalid Iori environment ID"},
		{"wrong project kind", []string{"app", "list", "--project", "account/" + reservationProject}, "invalid Iori project ID"},
		{"nested app", []string{"env", "list", "--app", "app/app/" + reservationApp}, "invalid Iori application ID"},
		{"empty revision", []string{"status", "--env", env, "--revision", "revision/"}, "invalid Iori revision"},
		{"nested revision", []string{"spec", "show", "--env", env, "--revision", "revision/revision/2"}, "invalid Iori revision"},
		{"wrong revision kind", []string{"rollback", "--env", env, "--to", "env/2", "--intent-file", intent}, "invalid Iori rollback revision"},
		{"matching promotion environments", []string{"promote", "--from-env", env, "--env", logEnvironment, "--revision", "revision/2",
			"--spec", "missing", "--intent-file", intent}, "requires two different environment IDs"},
		{"two status target forms", []string{"status", env, "--env", env}, "use either a positional environment reference or --env"},
		{"wrong Vault kind", []string{"secret", "delete", "--secret", "config/" + vaultReadTestSecret,
			"--expected-version", "1", "--intent-file", intent}, "invalid Iori Vault item ID"},
		{"nested Vault reference", []string{"secret", "delete", "--secret", "secret/" + secret,
			"--expected-version", "1", "--intent-file", intent}, "invalid Iori Vault item ID"},
		{"empty Vault reference", []string{"secret", "delete", "--secret", "secret/",
			"--expected-version", "1", "--intent-file", intent}, "invalid Iori Vault item ID"},
		{"protected write version", []string{"secret", "delete", "--secret", secret,
			"--expected-version", "revision/1", "--intent-file", intent}, "invalid Iori Vault item version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			if code := run(t.Context(), tc.args, &out, &diagnostics); code != 2 || out.Len() != 0 || !strings.Contains(diagnostics.String(), tc.want) {
				t.Fatalf("exit = %d, stdout = %q, stderr = %q", code, &out, &diagnostics)
			}
			if _, err := os.Lstat(intent); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("invalid command created an intent: %v", err)
			}
		})
	}
}

func TestCLIFlagsPreserveSuccessfulSyntax(t *testing.T) {
	if _, err := parseCommand([]string{"deploy", "--env", "first", "--env", logEnvironment, "--spec", "app.yaml"}); err == nil {
		t.Fatal("a second environment must not silently redirect a deployment")
	}
	cmd, err := parseCommand([]string{"deploy", "--env", logEnvironment,
		"--spec=--input.yaml", "--wait=false", "--wait", "-o", "wide", "--output", "json", "--"})
	if err != nil || cmd.envID != logEnvironment || cmd.specFile != "--input.yaml" || !cmd.wait || cmd.output != "json" {
		t.Fatalf("deploy parsed as %+v, error = %v", cmd, err)
	}
	cmd, err = parseCommand([]string{"get", "-o", "json", "env", "--", logEnvironment})
	if err != nil || cmd.name != "env get" || cmd.resourceID != logEnvironment || cmd.output != "json" {
		t.Fatalf("get parsed as %+v, error = %v", cmd, err)
	}
	cmd, err = parseCommand([]string{"app", "list", "--project", reservationProject, "--page-token", "-12"})
	if err != nil || cmd.catalogPage.Token == nil || *cmd.catalogPage.Token != "-12" {
		t.Fatalf("app list parsed as %+v, error = %v", cmd, err)
	}
	flags := newCommandFlags("fixture")
	number := flags.Int("number", 0, "signed integer")
	duration := flags.Duration("duration", 0, "signed duration")
	if err := flags.parse([]string{"--number", "-12", "--duration", "-.5s"}); err != nil || *number != -12 || *duration != -500*time.Millisecond {
		t.Fatalf("signed number = %d, duration = %v, error = %v", *number, *duration, err)
	}
}
