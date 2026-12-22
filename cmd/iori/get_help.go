// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"strings"
)

const (
	getProfileHelp = "Use --profile NAME to select a saved profile outside the admin console."
	getOutputHelp  = "Use -o table (default), -o wide, -o name or -o json."
)

var getResourceUsage = map[string]string{
	"account": `List the accounts visible to you or show one by ID.
Sign in as the same user with iori auth login and iori auth login --registration.

Usage:
  iori get accounts
  iori get account ACCOUNT_ID
  iori get account/ACCOUNT_ID

Examples:
  iori get accounts -o name
  iori get account/ACCOUNT_ID -o json`,
	"member": `Show the current membership of one user in one account.
Sign in as the same user with iori auth login and iori auth login --registration.
Use the accountId and userId from the invitation receipt. Check for ACTIVE before granting project access.

Usage:
  iori get member USER_ID --account ACCOUNT_ID
  iori get member/USER_ID --account ACCOUNT_ID

Examples:
  iori get member USER_ID --account ACCOUNT_ID -o wide
  iori get member/USER_ID --account account/ACCOUNT_ID -o json`,
	"project": `List the projects visible to you or show one by ID.
Sign in as the same user with iori auth login and iori auth login --registration.
To filter by account, use account/ACCOUNT_ID from iori get accounts -o name or the account ID.

Usage:
  iori get projects [--account ACCOUNT_ID]
  iori get project PROJECT_ID
  iori get project/PROJECT_ID

Examples:
  iori get projects --account account/ACCOUNT_ID -o name
  iori get project/PROJECT_ID -o wide`,
	"grant": `List the Iori grants visible to you in one project or show one binding.
Sign in as the same user with iori auth login and iori auth login --registration.
Use project/PROJECT_ID from iori get projects -o name or the project ID.
Use an ID from the grant list or the bindingId from the project grant receipt.
For iori.observer, TARGETS shows the exact application and environment.
The status describes the recorded assignment. Check effective access as the recipient.

Usage:
  iori get grants --project PROJECT_ID
  iori get grant BINDING_ID --project PROJECT_ID
  iori get grant/BINDING_ID --project PROJECT_ID

Examples:
  iori get grants --project project/PROJECT_ID -o wide
  iori get grant/BINDING_ID --project project/PROJECT_ID -o json`,
	"app": `List applications in one project or show one by exact ID or name.
Copy project/PROJECT_ID from iori get projects -o name, or use the project ID.
Use iori context use --project project/PROJECT_ID to save the default project for iori get apps.
Use iori get app/NAME within that project.
Reuse app/APP_ID from -o name with iori get envs --app app/APP_ID.
For the list, use --page-size N and --page-token TOKEN.

Usage:
  iori get apps
  iori get apps --project PROJECT_ID
  iori get app APP_ID
  iori get app/APP_ID

Examples:
  iori get apps --project project/PROJECT_ID -o name
  iori get app/APP_ID -o wide`,
	"env": `List environments in one application or show one by exact ID or name.
Copy app/APP_ID from iori get apps --project PROJECT_ID -o name, or use the application ID.
Use iori describe env/ENV_ID to see registration and component state.
After iori context use --app app/NAME, use iori get envs and iori get env/NAME.
For the list, use --page-size N and --page-token TOKEN.

Usage:
  iori get envs --app APP_ID
  iori get env ENV_ID
  iori get env/ENV_ID

Examples:
  iori get envs --app app/APP_ID -o name
  iori get env/ENV_ID -o wide`,
	"assignment": `Show the requested controller assignment generation and its state for one environment.
Find ENV_ID with iori get envs --app APP_ID. Use -o wide to see the previous active controller during pending_barrier.

Usage:
  iori get assignment --env ENV_ID
  iori get assignment/ENV_ID

Examples:
  iori get assignment --env env/ENV_ID -o name
  iori get assignment/ENV_ID -o wide`,
	"revision": `List saved revisions for one environment or show a revision by number.
Find ENV_ID with iori get envs --app APP_ID. Use revision/N with the same --env.
Use -o wide for the revision digest and environment ID.

Usage:
  iori get revisions --env ENV_ID
  iori get revision N --env ENV_ID
  iori get revision/N --env ENV_ID

Examples:
  iori get revisions --env env/ENV_ID -o name
  iori get revision/17 --env env/ENV_ID -o wide`,
	"events": `List Iori audit events for one environment with readAudit permission.
Use an exact env/ENV_ID from get envs, or use the environment ID received with a grant.
After context use --app app/NAME, use events --for env/NAME.
The events and get events commands use the same environment audit.
Use --page-size N to bound the page. Read nextPageToken with -o json and pass it with --page-token TOKEN for the same environment.

Usage:
  iori events --for env/ENV_ID
  iori events --env ENV_ID
  iori get events --for env/ENV_ID
  iori get events --env ENV_ID

Examples:
  iori events --for env/ENV_ID -o wide
  iori get events --for env/ENV_ID -o wide
  iori events --env env/ENV_ID --page-size 20 -o json`,
	"database": `List accepted PostgreSQL orders in the current declaration for one environment or show one order by SOURCE ID.
Find ENV_ID with iori get envs --app APP_ID. Use database/SOURCE_ID with the same --env.
Pass REQUEST ID or database/SOURCE_ID as --database to logs db and workload grant.
Use describe database/SOURCE_ID or wait --for=condition=Ready database/SOURCE_ID with the same --env for owner status.

Usage:
  iori get databases --env ENV_ID
  iori get database SOURCE_ID --env ENV_ID
  iori get database/SOURCE_ID --env ENV_ID

Examples:
  iori get databases --env env/ENV_ID -o name
  iori get database/SOURCE_ID --env env/ENV_ID -o json`,
	"secret": `List secret metadata for one environment or show metadata for one secret by ID.
Find ENV_ID with iori get envs --app APP_ID. For the list, use --page-size N and --page-token TOKEN.

Usage:
  iori get secrets --env ENV_ID
  iori get secret SECRET_ID
  iori get secret/SECRET_ID

Examples:
  iori get secrets --env env/ENV_ID -o name
  iori get secret/SECRET_ID -o wide`,
	"config": `List config metadata for one environment or show metadata for one config by ID.
Find ENV_ID with iori get envs --app APP_ID. For the list, use --page-size N and --page-token TOKEN.

Usage:
  iori get configs --env ENV_ID
  iori get config CONFIG_ID
  iori get config/CONFIG_ID

Examples:
  iori get configs --env env/ENV_ID -o name
  iori get config/CONFIG_ID -o json`,
}

func showGetHelp(topic string, inside bool, stdout, stderr io.Writer) int {
	usage := getUsage
	var kind string
	if topic != "" {
		resource, _, _ := strings.Cut(topic, "/")
		kind = getResourceKind(resource)
		switch kind {
		case "grants":
			kind = "grant"
		case "revisions":
			kind = "revision"
		}
		var ok bool
		usage, ok = getResourceUsage[kind]
		if !ok {
			hint := "iori get --help"
			if inside {
				hint = "get --help"
			}
			fmt.Fprintf(stderr, "Unknown get resource. Use %s to see the available resources.\n", hint)
			return 2
		}
		outputHelp := getOutputHelp
		if kind == "events" {
			outputHelp = "Use -o table (default), -o wide or -o json."
		}
		usage += "\n\n" + outputHelp + "\n" + getProfileHelp
	}
	if inside {
		usage = strings.ReplaceAll(usage, "iori ", "")
		usage = strings.ReplaceAll(usage, getProfileHelp, "The console uses its installed profile.")
	}
	fmt.Fprintln(stdout, usage)
	if kind == "env" {
		showEnvDiagnosticsHelp(stdout, inside)
	}
	return 0
}
