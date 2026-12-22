// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
)

const getUsage = `Browse the resources available to your current identity.

  iori get accounts
  iori get account ACCOUNT_ID
  iori get member USER_ID --account ACCOUNT_ID
  iori get member/USER_ID --account ACCOUNT_ID
  iori get projects [--account ACCOUNT_ID]
  iori get project PROJECT_ID
  iori get grants --project PROJECT_ID
  iori get grant BINDING_ID --project PROJECT_ID
  iori get apps --project PROJECT_ID
  iori get app APP_ID
  iori get envs --app APP_ID
  iori get env ENV_ID
  iori get assignment --env ENV_ID
  iori get assignment/ENV_ID
  iori get revisions --env ENV_ID
  iori get revision N --env ENV_ID
  iori get revision/N --env ENV_ID
  iori get events --for env/ENV_ID
  iori get events --env ENV_ID
  iori get databases --env ENV_ID
  iori get database SOURCE_ID --env ENV_ID
  iori get database/SOURCE_ID --env ENV_ID
  iori get secrets --env ENV_ID
  iori get secret SECRET_ID
  iori get configs --env ENV_ID
  iori get config CONFIG_ID

Use iori get RESOURCE --help for resource-specific help.
` + getOutputHelp + `
Use kind/ID for account, member, project, grant, app, env, assignment, secret or config returned by -o name.
Parent flags accept a raw ID or the matching reference from -o name.
  --account account/ACCOUNT_ID, --project project/PROJECT_ID,
  --app app/APP_ID, --env env/ENV_ID.
Use context use --app app/NAME in the selected project, then get envs or get env/NAME.
Environment names in --env env/NAME and events --for env/NAME use that application.
Reuse env/ENV_ID with iori describe, iori logs, iori top and iori status.
Use --page-size N and --page-token TOKEN on app, env, secret and config lists.
` + getProfileHelp + `

Accounts, members, projects and grants require both auth login and auth login --registration.
Read the current membership of one invited user in the same account. Use the
userId from the invitation receipt and keep --account when using member/USER_ID.
List the Iori grants visible to you in one project. Use a listed ID or the
bindingId from the project grant receipt for a single grant. Its status
describes the recorded assignment. Check effective access as the recipient.
The controller assignment shows the latest requested generation and its state.
Use -o wide to see the previous active controller during pending_barrier.
Database orders show accepted requests, without provisioning or access status.
Use database/SOURCE_ID with the same --env. Database logs and workload grants use REQUEST_ID.
Secret and config reads show metadata only.
Use -o wide to see the revision digest and environment ID.
Use revision/N with the same --env.
Registration confirms the identity of a resource. To check a running
revision, use iori status --env ENV_ID.`

// resourceArgument strips one expected kubectl-style type prefix before
// validation and intent binding. Keep an empty reference invalid even when the
// flag is optional, so e.g. --env env/ cannot silently clear the target.
func resourceArgument(kind, value string) string {
	if id, ok := strings.CutPrefix(value, kind+"/"); ok && id != "" {
		return id
	}
	return value
}

func parseGet(args []string, profile, commandName string) (command, error) {
	var cmd command
	flags := newCommandFlags(commandName)
	var account, project, app, eventTarget string
	var accountFlags, projectFlags, envFlags int
	var observationSince, observationStart, observationEnd string
	flags.StringVar(&cmd.profile, "profile", profile, "profile")
	flags.StringVar(&cmd.output, "output", "table", "table, wide, name or json")
	flags.StringVar(&cmd.output, "o", "table", "table, wide, name or json")
	if commandName == "describe" {
		flags.BoolVar(&cmd.resources, "resources", false, "add current verified CPU and memory usage")
		flags.BoolVar(&cmd.observability.enabled, "observability", false, "summarize environment logs and HTTP measurements")
		singleStringFlag(flags, "since", &observationSince)
		singleStringFlag(flags, "start", &observationStart)
		singleStringFlag(flags, "end", &observationEnd)
	}
	flags.Func("account", "parent account ID", func(value string) error {
		account = value
		accountFlags++
		return nil
	})
	flags.Func("project", "parent project ID", func(value string) error {
		project = value
		projectFlags++
		return nil
	})
	singleStringFlag(flags, "app", &app)
	flags.Func("env", "parent environment ID", func(value string) error {
		cmd.envID = value
		envFlags++
		return nil
	})
	singleStringFlag(flags, "for", &eventTarget)
	catalogFlags(flags, &cmd.catalogPage)
	argsOnly, err := flags.parseArgs(args, true)
	if commandName == "events" {
		argsOnly = append([]string{"events"}, argsOnly...)
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) && len(argsOnly) > 0 {
			cmd.getHelpTopic = argsOnly[0]
		}
		return cmd, err
	}
	if len(argsOnly) == 0 {
		return cmd, flag.ErrHelp
	}
	if len(argsOnly) > 2 {
		return cmd, flags.argumentError("specify one resource type and at most one ID")
	}
	formats := []string{"table", "wide", "name", "json"}
	if commandName == "describe" {
		formats = []string{"table", "json"}
	} else if argsOnly[0] == "events" {
		formats = []string{"table", "wide", "json"}
	}
	if err := flags.validateOutput(cmd.output, formats...); err != nil {
		return cmd, err
	}
	if !profileName.MatchString(cmd.profile) {
		return cmd, flags.argumentError("invalid Iori profile name")
	}
	account = resourceArgument("account", account)
	project = resourceArgument("project", project)
	app = resourceArgument("app", app)
	cmd.envID = resourceArgument("env", cmd.envID)

	var qualifiedName bool
	if len(argsOnly) == 1 {
		if kind, id, found := strings.Cut(argsOnly[0], "/"); found {
			argsOnly = []string{kind, id}
			qualifiedName = true
		}
	}
	suppliedAccount := accountFlags > 0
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
	kind := getResourceKind(argsOnly[0])
	if cmd.resources && kind != "env" {
		return cmd, flags.argumentError("use --resources with iori describe env/ENV_ID")
	}
	if observationSince != "" || observationStart != "" || observationEnd != "" || cmd.observability.enabled {
		if commandName != "describe" || kind != "env" || !cmd.observability.enabled {
			return cmd, flags.argumentError("use a time window with describe env/NAME --observability")
		}
		observation, err := parseDescribeObservationWindow(observationSince, observationStart, observationEnd)
		if err != nil {
			return cmd, err
		}
		cmd.observability = observation
	}
	if eventTarget != "" && (commandName == "describe" || kind != "events") {
		return cmd, flags.argumentError("use --for only with iori get events")
	}
	if commandName == "describe" {
		if kind == "app" {
			if len(argsOnly) != 2 || !validApplicationSelection(cmd.resourceID) ||
				paged || suppliedAccount || suppliedProject || suppliedApp || suppliedEnv {
				return cmd, flags.argumentError("describe app requires an exact ID or an application name in the selected project")
			}
			cmd.name = "app describe"
			return cmd, nil
		}
		if kind == "database" {
			if len(argsOnly) != 2 || envFlags != 1 || !validEnvironmentSelection(cmd.envID) ||
				paged || suppliedAccount || suppliedProject || suppliedApp || !validDatabaseStatusSelector(cmd.resourceID, qualifiedName) {
				return cmd, flags.argumentError("describe database requires one request ID or database/SOURCE_ID and --env ENV_ID")
			}
			cmd.name = "database describe"
			return cmd, nil
		}
		if kind != "env" || !validEnvironmentSelection(cmd.resourceID) ||
			paged || suppliedAccount || suppliedProject || suppliedApp || suppliedEnv {
			return cmd, flags.argumentError("describe requires an exact environment ID or an environment name in the selected application")
		}
		cmd.name = "env describe"
		return cmd, nil
	}
	if kind == "member" {
		if len(argsOnly) != 2 || !ids.IsValid(cmd.resourceID, "usr") || accountFlags != 1 || !ids.IsValid(account, "acc") ||
			paged || suppliedProject || suppliedApp || suppliedEnv {
			return cmd, errors.New("use iori get member USER_ID --account ACCOUNT_ID with the userId from the invitation receipt")
		}
		cmd.name, cmd.parentID = "member get", account
		return cmd, nil
	}
	if kind == "grants" {
		if len(argsOnly) != 1 || projectFlags != 1 || !ids.IsValid(project, "prj") ||
			paged || suppliedAccount || suppliedApp || suppliedEnv {
			return cmd, errors.New("use iori get grants --project PROJECT_ID. Find the ID with iori get projects")
		}
		cmd.name, cmd.parentID = "grant list", project
		return cmd, nil
	}
	if kind == "grant" {
		if len(argsOnly) != 2 || !ids.IsValid(cmd.resourceID, "acb") || projectFlags != 1 || !ids.IsValid(project, "prj") ||
			paged || suppliedAccount || suppliedApp || suppliedEnv {
			return cmd, errors.New("use iori get grant BINDING_ID --project PROJECT_ID with the bindingId from the project grant receipt")
		}
		cmd.name, cmd.parentID = "grant get", project
		return cmd, nil
	}
	if kind == "assignment" {
		const assignmentUsage = "use iori get assignment --env ENV_ID or iori get assignment/ENV_ID"
		if paged || suppliedAccount || suppliedProject || suppliedApp {
			return cmd, errors.New(assignmentUsage)
		}
		switch {
		case qualifiedName && envFlags == 0:
			cmd.envID = cmd.resourceID
		case len(argsOnly) == 1 && envFlags == 1:
		default:
			return cmd, errors.New(assignmentUsage)
		}
		if !validEnvironmentSelection(cmd.envID) {
			return cmd, errors.New(assignmentUsage)
		}
		cmd.name = "assignment get"
		return cmd, nil
	}
	if kind == "revisions" || kind == "revision" {
		const revisionUsage = "use iori get revisions --env ENV_ID or iori get revision N --env ENV_ID"
		if envFlags != 1 || !validEnvironmentSelection(cmd.envID) || paged || suppliedAccount || suppliedProject || suppliedApp {
			return cmd, errors.New(revisionUsage)
		}
		if kind == "revisions" && len(argsOnly) == 1 {
			cmd.name = "revision list"
			return cmd, nil
		}
		if kind == "revision" && parseRevisionNumber(cmd.resourceID) > 0 {
			cmd.name, cmd.revision = "revision get", cmd.resourceID
			return cmd, nil
		}
		return cmd, errors.New(revisionUsage)
	}
	if kind == "events" {
		eventCommand := "iori get events"
		if commandName == "events" {
			eventCommand = "iori events"
		}
		eventUsage := "use " + eventCommand + " --for env/ENV_ID or " + eventCommand + " --env ENV_ID"
		if len(argsOnly) != 1 || suppliedAccount || suppliedProject || suppliedApp || envFlags > 1 ||
			(eventTarget != "" && suppliedEnv) {
			return cmd, errors.New(eventUsage)
		}
		if eventTarget != "" {
			cmd.envID = positionalEnvironmentID([]string{eventTarget})
		}
		if !validEnvironmentSelection(cmd.envID) {
			return cmd, errors.New(eventUsage)
		}
		cmd.name = "event list"
		return cmd, nil
	}
	if kind == "database" {
		const databaseUsage = "use iori get databases --env ENV_ID or iori get database SOURCE_ID --env ENV_ID"
		if envFlags != 1 || !validEnvironmentSelection(cmd.envID) || paged || suppliedAccount || suppliedProject || suppliedApp {
			return cmd, errors.New(databaseUsage)
		}
		if len(argsOnly) == 1 {
			cmd.name = "database list"
			return cmd, nil
		}
		if argsOnly[0] == "databases" || !databaseidentity.ValidSourceID(cmd.resourceID) {
			return cmd, errors.New(databaseUsage + ". Use the SOURCE ID from iori get databases")
		}
		cmd.name = "database get"
		return cmd, nil
	}
	if len(argsOnly) == 2 && (paged || suppliedAccount || suppliedProject || suppliedApp || suppliedEnv) {
		return cmd, errors.New("a single resource uses only its ID. Parent and page flags apply to lists")
	}
	if suppliedAccount && (kind != "project" || !ids.IsValid(account, "acc")) {
		return cmd, errors.New("use --account ACCOUNT_ID with iori get projects or iori get member USER_ID. Find the ID with iori get accounts")
	}
	switch kind {
	case "account":
		if paged || suppliedProject || suppliedApp || suppliedEnv || (len(argsOnly) == 2 && !ids.IsValid(cmd.resourceID, "acc")) {
			return cmd, errors.New("use iori get accounts or iori get account ACCOUNT_ID")
		}
		cmd.name = "account list"
	case "project":
		if paged || suppliedProject || suppliedApp || suppliedEnv || (len(argsOnly) == 2 && !ids.IsValid(cmd.resourceID, "prj")) {
			return cmd, errors.New("use iori get projects [--account ACCOUNT_ID] or iori get project PROJECT_ID")
		}
		cmd.name, cmd.parentID = "project list", account
	case "app":
		if len(argsOnly) == 2 {
			if !validApplicationSelection(cmd.resourceID) {
				return cmd, errors.New("expected an application ID or an exact name in the selected project. Use iori get apps")
			}
			cmd.name = "app get"
		} else {
			if suppliedApp || suppliedEnv || (suppliedProject && !ids.IsValid(project, "prj")) {
				return cmd, errors.New("use iori get apps with a selected project or pass --project PROJECT_ID. Find the project with iori get projects -o name")
			}
			cmd.name, cmd.parentID = "app list", project
		}
	case "env":
		if len(argsOnly) == 2 {
			if !validEnvironmentSelection(cmd.resourceID) {
				return cmd, errors.New("expected an environment ID or an exact name in the selected application. Use iori get envs")
			}
			cmd.name = "env get"
		} else {
			if suppliedProject || suppliedEnv || (suppliedApp && !validApplicationSelection(app)) {
				return cmd, errors.New("use iori get envs with a selected application or pass --app app/NAME or --app app/ID")
			}
			cmd.name, cmd.parentID = "env list", app
		}
	case "config", "secret":
		if len(argsOnly) == 2 {
			if !vaultinput.ValidItemID(kind, cmd.resourceID) {
				return cmd, fmt.Errorf("expected a %s ID. Use iori get %ss --env ENV_ID", kind, kind)
			}
			cmd.name, cmd.vaultID = kind+" get", cmd.resourceID
		} else {
			if suppliedProject || suppliedApp || envFlags != 1 || !validEnvironmentSelection(cmd.envID) {
				return cmd, fmt.Errorf("use iori get %ss --env ENV_ID. Find the ID with iori get envs --app APP_ID", kind)
			}
			cmd.name = kind + " list"
		}
	default:
		return cmd, errors.New("unknown resource. Use iori get --help to see available resources")
	}
	return cmd, nil
}

// Keep the singular/plural forms distinct where they select different operations.
func getResourceKind(resource string) string {
	switch resource {
	case "account", "accounts":
		return "account"
	case "project", "projects":
		return "project"
	case "app", "apps", "application", "applications":
		return "app"
	case "env", "envs", "environment", "environments":
		return "env"
	case "database", "databases", "db":
		return "database"
	case "config", "configs":
		return "config"
	case "secret", "secrets":
		return "secret"
	default:
		return resource
	}
}

func reportCatalogError(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, err)
	switch {
	case errors.Is(err, errProjectCatalogFileMode):
		return 2
	case errors.Is(err, errProjectCatalogPrimaryLogin):
		return 3
	}
	return ioriclient.ExitCode(err)
}

func runGetKanameCatalog(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	var accounts []ioriclient.KanameAccount
	var projects []ioriclient.KanameProject
	var err error
	if cmd.name == "account list" {
		accounts, err = listIoriAccounts(ctx, cmd.profile)
	} else {
		projects, err = listIoriProjects(ctx, cmd.profile, cmd.parentID)
	}
	if err != nil {
		return reportCatalogError(stderr, err)
	}
	// The installed Kaname gateway only exposes authorized lists. Resolve
	// a point read within that list without a second, broader IAM request.
	if cmd.resourceID != "" {
		if cmd.name == "account list" {
			pos := slices.IndexFunc(accounts, func(a ioriclient.KanameAccount) bool { return a.ID == cmd.resourceID })
			if pos < 0 {
				fmt.Fprintln(stderr, "Account not found in your catalog. Use iori get accounts.")
				return 1
			}
			accounts = accounts[pos : pos+1]
		} else {
			pos := slices.IndexFunc(projects, func(p ioriclient.KanameProject) bool { return p.ID == cmd.resourceID })
			if pos < 0 {
				fmt.Fprintln(stderr, "Project not found in your catalog. Use iori get projects.")
				return 1
			}
			projects = projects[pos : pos+1]
		}
	}
	switch {
	case cmd.output == "json" && cmd.resourceID != "" && cmd.name == "account list":
		err = json.NewEncoder(stdout).Encode(accounts[0])
	case cmd.output == "json" && cmd.resourceID != "":
		err = json.NewEncoder(stdout).Encode(projects[0])
	case cmd.name == "account list":
		err = writeAccountCatalog(stdout, cmd.output, accounts)
	default:
		err = writeProjectCatalog(stdout, cmd.output, projects)
	}
	if err != nil {
		fmt.Fprintln(stderr, "cannot write the Kaname catalog")
		return 1
	}
	return 0
}
