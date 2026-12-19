// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"strings"
)

// Resolve help from the same usage lines that document the runnable
// commands. Only known command names may be printed, never flag values.
func showHelp(args []string, inside bool, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "get" {
		fmt.Fprintln(stdout, getHelp(inside))
		return 0
	}
	prefix := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		prefix = args[0]
		switch args[0] {
		case "profile", "auth", "project", "app", "env", "spec", "audit", "operation", "image", "secret", "config", "logs":
			if len(args) > 1 && !strings.HasPrefix(args[1], "-") {
				prefix += " " + args[1]
			}
		}
	}
	if prefix == "" && !inside {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	var rows []string
	for line := range strings.SplitSeq(usage, "\n") {
		command, ok := strings.CutPrefix(line, "  iori ")
		if !ok {
			continue
		}
		if inside && (strings.HasPrefix(command, "admin ") || strings.HasPrefix(command, "kubelet-") || strings.HasPrefix(command, "profile ")) {
			continue
		}
		if prefix != "" && command != prefix && !strings.HasPrefix(command, prefix+" ") {
			continue
		}
		if inside {
			line = "  " + strings.ReplaceAll(command, "iori ", "")
		}
		rows = append(rows, line)
	}
	if len(rows) == 0 {
		fmt.Fprintln(stderr, "Unknown help topic. Use help to see the available commands.")
		return 2
	}
	fmt.Fprintln(stdout, strings.Join(rows, "\n"))
	switch prefix {
	case "auth", "auth login":
		fmt.Fprintln(stdout, "Sign in first. Use --registration with the same user for projects and app registration. Use --vault for secrets and configs.")
	case "auth status":
		fmt.Fprintln(stdout, "Inspect credentials locally. This does not test access to a project or an environment.")
	case "deploy":
		fmt.Fprintln(stdout, "Validate the spec before deployment. Save an intent file to resume the same request after an interruption.")
	case "project", "project create":
		fmt.Fprintln(stdout, "Select an account with get accounts. Repeat the same command and intent file to check an accepted operation without submitting it again.")
	case "describe":
		fmt.Fprintln(stdout, "Show registration, the saved revision, its exact status and next action. Use env/ENV_ID or env ENV_ID.")
	case "status":
		fmt.Fprintln(stdout, "Use --watch to wait for a revision. Use --revision N to follow an exact revision.")
	case "app create", "env create":
		fmt.Fprintln(stdout, "A configured registration profile continues registration after reservation. Use --reserve-only to stop after reservation.")
	}
	return 0
}
