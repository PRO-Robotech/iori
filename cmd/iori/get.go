// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
)

const getUsage = `Browse the resources available to your current identity.

  iori get projects
  iori get apps --project PROJECT_ID
  iori get app APP_ID
  iori get envs --app APP_ID
  iori get env ENV_ID
  iori get databases --env ENV_ID
  iori get secrets --env ENV_ID
  iori get secret SECRET_ID
  iori get configs --env ENV_ID
  iori get config CONFIG_ID

Use -o table (default), -o wide, -o name or -o json.
Use kind/ID for app, env, secret or config returned by -o name.
Use --page-size N and --page-token TOKEN on app, env, secret and config lists.
Use --profile NAME to select a saved profile outside the admin console.

Projects require both auth login and auth login --registration.
Database orders show accepted requests, without provisioning or access status.
Secret and config reads show metadata only.
Registration confirms the identity of a resource. To check a running
revision, use iori status --env ENV_ID.`

func parseGet(args []string, profile string) (command, error) {
	var cmd command
	flags := flag.NewFlagSet("get", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var project, app string
	flags.StringVar(&cmd.profile, "profile", profile, "profile")
	flags.StringVar(&cmd.output, "output", "table", "table, wide, name or json")
	flags.StringVar(&cmd.output, "o", "table", "table, wide, name or json")
	flags.StringVar(&project, "project", "", "parent project ID")
	flags.StringVar(&app, "app", "", "parent application ID")
	flags.StringVar(&cmd.envID, "env", "", "parent environment ID")
	catalogFlags(flags, &cmd.catalogPage)
	var argsOnly []string
	// Permit flags on either side of the resource and ID. Keep values (in
	// particular page cursors) out of diagnostics for malformed input.
	for len(args) > 0 {
		if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
			return cmd, flag.ErrHelp
		} else if err != nil {
			return cmd, errors.New("invalid get option. Use iori get --help for the supported flags")
		}
		if flags.NArg() == 0 {
			break
		}
		argsOnly = append(argsOnly, flags.Arg(0))
		args = flags.Args()[1:]
	}
	if len(argsOnly) == 0 {
		return cmd, flag.ErrHelp
	}
	if len(argsOnly) > 2 {
		return cmd, errors.New("specify one resource type and at most one ID. Use iori get --help")
	}
	switch cmd.output {
	case "table", "wide", "name", "json":
	default:
		return cmd, errors.New("choose -o table, -o wide, -o name or -o json")
	}
	if !profileName.MatchString(cmd.profile) {
		return cmd, errors.New("invalid Iori profile name")
	}
	if len(argsOnly) == 1 {
		if kind, id, found := strings.Cut(argsOnly[0], "/"); found {
			argsOnly = []string{kind, id}
		}
	}
	var suppliedProject, suppliedApp, suppliedEnv bool
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "project":
			suppliedProject = true
		case "app":
			suppliedApp = true
		case "env":
			suppliedEnv = true
		}
	})
	if len(argsOnly) == 2 {
		cmd.resourceID = argsOnly[1]
	}
	paged := cmd.catalogPage.Size != nil || cmd.catalogPage.Token != nil
	if len(argsOnly) == 2 && (paged || suppliedProject || suppliedApp || suppliedEnv) {
		return cmd, errors.New("a single resource uses only its ID. Parent and page flags apply to lists")
	}
	switch argsOnly[0] {
	case "projects", "project":
		if len(argsOnly) != 1 || paged || suppliedProject || suppliedApp || suppliedEnv {
			return cmd, errors.New("use iori get projects to list the projects available through Kaname")
		}
		cmd.name = "project list"
	case "applications", "application", "apps", "app":
		if len(argsOnly) == 2 {
			if !jwsv1.ValidApplicationID(cmd.resourceID) {
				return cmd, errors.New("expected an application ID. Use iori get apps --project PROJECT_ID")
			}
			cmd.name = "app get"
		} else {
			if suppliedApp || suppliedEnv || !ids.IsValid(project, "prj") {
				return cmd, errors.New("use iori get apps --project PROJECT_ID. Find the ID with iori get projects")
			}
			cmd.name, cmd.parentID = "app list", project
		}
	case "environments", "environment", "envs", "env":
		if len(argsOnly) == 2 {
			if !jwsv1.ValidEnvironmentID(cmd.resourceID) {
				return cmd, errors.New("expected an environment ID. Use iori get envs --app APP_ID")
			}
			cmd.name = "env get"
		} else {
			if suppliedProject || suppliedEnv || !jwsv1.ValidApplicationID(app) {
				return cmd, errors.New("use iori get envs --app APP_ID. Find the ID with iori get apps --project PROJECT_ID")
			}
			cmd.name, cmd.parentID = "env list", app
		}
	case "databases", "database", "db":
		if len(argsOnly) != 1 || paged || suppliedProject || suppliedApp || !jwsv1.ValidEnvironmentID(cmd.envID) {
			return cmd, errors.New("use iori get databases --env ENV_ID to list the database orders")
		}
		cmd.name, cmd.resourceID = "database list", cmd.envID
	case "configs", "config", "secrets", "secret":
		kind := strings.TrimSuffix(argsOnly[0], "s")
		if len(argsOnly) == 2 {
			if !vaultinput.ValidItemID(kind, cmd.resourceID) {
				return cmd, fmt.Errorf("expected a %s ID. Use iori get %ss --env ENV_ID", kind, kind)
			}
			cmd.name, cmd.vaultID = kind+" get", cmd.resourceID
		} else {
			if suppliedProject || suppliedApp || !jwsv1.ValidEnvironmentID(cmd.envID) {
				return cmd, fmt.Errorf("use iori get %ss --env ENV_ID. Find the ID with iori get envs --app APP_ID", kind)
			}
			cmd.name = kind + " list"
		}
	default:
		return cmd, errors.New("unknown resource. Use iori get --help to see available resources")
	}
	return cmd, nil
}

func runGetProjects(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	projects, err := listIoriProjects(ctx, cmd.profile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		switch {
		case errors.Is(err, errProjectCatalogFileMode):
			return 2
		case errors.Is(err, errProjectCatalogPrimaryLogin):
			return 3
		}
		return ioriclient.ExitCode(err)
	}
	if err := writeProjectCatalog(stdout, cmd.output, projects); err != nil {
		fmt.Fprintln(stderr, "cannot write the Iori project list")
		return 1
	}
	return 0
}

// The attached console does not require the binary prefix on every line.
func getHelp(inside bool) string {
	if inside {
		text := strings.ReplaceAll(getUsage, "iori ", "")
		return strings.ReplaceAll(text, "Use --profile NAME to select a saved profile outside the admin console.", "The console uses its installed profile.")
	}
	return getUsage
}
