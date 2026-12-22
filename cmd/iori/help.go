// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"strings"
)

type helpMode uint8

const (
	localHelp helpMode = iota
	consoleHelp
	attachedConsoleHelp
)

const (
	profileSelectionUsage = " [--profile NAME]"
	manualCallbackUsage   = " [--no-browser [--callback-port PORT]]"
)

func showParsedHelp(args []string, cmd command, mode helpMode, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "get" {
		return showGetHelp(cmd.getHelpTopic, mode != localHelp, stdout, stderr)
	}
	return showHelp(args, mode, stdout, stderr)
}

// Local help can describe console commands without opening a session or
// accepting any of their credentials or resource identifiers.
func consoleTopic(args []string) string {
	if len(args) > 0 && args[0] == "admin" {
		args = args[1:]
	}
	if len(args) < 1 || len(args) > 2 {
		return ""
	}
	switch args[0] {
	case "project":
		if len(args) == 2 && args[1] == "grant" {
			return adminProjectUsage
		}
	case "workload":
		if len(args) == 1 || args[1] == "get" || args[1] == "grant" || args[1] == "revoke" {
			return adminWorkloadUsage
		}
	case "web":
		if len(args) == 1 || args[1] == "check" {
			return adminWebUsage
		}
	}
	return ""
}

func showConsoleTopic(usage string, stdout io.Writer) {
	fmt.Fprintln(stdout, "Open the installed console with iori admin attach --port PORT console. Run the command at its prompt.")
	fmt.Fprintln(stdout, usage)
}

// Resolve help from the same usage lines that document the runnable
// commands. Only known command names may be printed, never flag values.
func showHelp(args []string, mode helpMode, stdout, stderr io.Writer) int {
	inside := mode != localHelp
	if !inside {
		if topic := consoleTopic(args); topic != "" {
			showConsoleTopic(topic, stdout)
			return 0
		}
	}
	if len(args) > 0 && args[0] == "events" {
		return showGetHelp("events", inside, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "get" {
		topic := ""
		if len(args) > 1 && !strings.HasPrefix(args[1], "-") {
			topic = args[1]
		}
		return showGetHelp(topic, inside, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "logs" {
		return showLogsHelp(args[1:], inside, stdout, stderr)
	}
	prefix := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		prefix = args[0]
		switch args[0] {
		case "top":
			if len(args) > 1 {
				kind, _, _ := strings.Cut(args[1], "/")
				if getResourceKind(kind) == "database" {
					prefix = "top database"
				}
			}
		case "describe":
			if len(args) > 1 {
				kind, _, _ := strings.Cut(args[1], "/")
				switch getResourceKind(kind) {
				case "app":
					prefix = "describe app"
				case "env":
					prefix = "describe env"
				case "database":
					prefix = "describe database"
				}
			}
		case "database":
			if len(args) > 1 && !strings.HasPrefix(args[1], "-") {
				prefix += " " + args[1]
				if prefix == "database migration" && len(args) > 2 && !strings.HasPrefix(args[2], "-") {
					prefix += " " + args[2]
				}
			}
		case "profile", "auth", "context", "account", "member", "grant", "project", "app", "env", "create", "spec", "audit", "operation", "image", "secret", "config":
			if len(args) > 1 && !strings.HasPrefix(args[1], "-") {
				prefix += " " + args[1]
			}
		}
	}
	if prefix == "" && !inside {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	if inside && isSelfServiceCommand(prefix) {
		fmt.Fprintln(stdout, "Exit the console and use the protected input prompts in your local terminal.")
		fmt.Fprintln(stdout, adminAttachAuthUsage)
		return 0
	}
	var rows []string
	for line := range strings.SplitSeq(usage, "\n") {
		command, ok := strings.CutPrefix(line, "  iori ")
		if !ok {
			continue
		}
		if inside && (strings.HasPrefix(command, "completion ") || strings.HasPrefix(command, "admin ") || strings.HasPrefix(command, "kubelet-") || strings.HasPrefix(command, "profile ")) {
			continue
		}
		if action, ok := strings.CutPrefix(command, "auth "); inside && ok {
			subcommand, _, _ := strings.Cut(action, " ")
			if isSelfServiceCommand("auth " + subcommand) {
				continue
			}
		}
		if prefix != "" && command != prefix && !strings.HasPrefix(command, prefix+" ") &&
			!((prefix == "describe database" || prefix == "top database") && strings.HasPrefix(command, prefix+"/")) {
			continue
		}
		if mode == attachedConsoleHelp {
			command = strings.ReplaceAll(command, profileSelectionUsage, "")
			command = strings.TrimSuffix(command, manualCallbackUsage)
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
	prefix = canonicalCreationCommand(prefix)
	switch prefix {
	case "member", "member invite", "project create":
		fmt.Fprintln(stdout, "Use an account ID or the account/ID printed by get accounts -o name.")
	case "grant", "grant create", "grant revoke":
		fmt.Fprintln(stdout, "You can paste get -o name references such as account/ID, project/ID, member/ID, app/ID and env/ID. Revoke with grant/ID and repeat the same binding in --confirm.")
	case "app create", "env create":
		fmt.Fprintln(stdout, "Use a project/ID for --project or an app/ID for --app, as printed by get -o name. Bare IDs also work.")
	case "image", "image import":
		fmt.Fprintln(stdout, "Import an approved digest-pinned iori/imports image after auth login --acr 2. Use the returned image digest in your declaration.")
		fmt.Fprintln(stdout, "Omit --app to use the selected application, or pass app/NAME under the selected project. An exact application ID works without a context.")
		fmt.Fprintln(stdout, "In an installed admin console with the notes example configured, use image import --example notes in place of --source.")
	case "spec render":
		fmt.Fprintln(stdout, "Select the application. To use a compatible Notes image, import an approved source with image import --source SOURCE_IMAGE.")
		fmt.Fprintln(stdout, "Pass the returned zot.prt-zot.svc.cluster.local:5000/iori/apps/ACCOUNT_ID--APPLICATION_ID@sha256:DIGEST as --image in all three stages. Use the same digest as the saved order.")
		fmt.Fprintln(stdout, "Omit --image to use the pinned Notes example configured in the installed admin console. Import it with image import --example notes.")
		fmt.Fprintln(stdout, "The order stage renders a suspended worker and the notes-db request for an empty environment. Apply that file with --if-empty and wait for PostgreSQL.")
		fmt.Fprintln(stdout, "Use a new environment in the same application for the migration stage. Set --database-env to the environment containing the order.")
		fmt.Fprintln(stdout, "Apply the Job with --if-empty. Run database migration preview and approve for the Job environment before waiting for completion.")
		fmt.Fprintln(stdout, "The application stage checks the saved order and existing workload grants. Specify registered Config and Secret IDs. Optional version flags pin earlier versions.")
		fmt.Fprintln(stdout, "Render to the console or save with --out-file. Complete the separate schema migration before applying the application declaration.")
	case "delete":
		fmt.Fprintln(stdout, "Use --if-revision 0 for your unused, unconfirmed environment reservation after auth login --acr 2.")
		fmt.Fprintln(stdout, "Keep the first environment created with the application. Web services and environments with PostgreSQL, Vault data or route history also require retention.")
		fmt.Fprintln(stdout, "With Kaname withdrawal enabled, pass a dependency-free worker environment's exact stopped revision and sign in with auth login --registration --acr 2.")
		fmt.Fprintln(stdout, "Repeat the exact command after an interruption. Use a new env create intent file to reserve the same name again.")
	}
	switch prefix {
	case "completion", "completion bash":
		fmt.Fprintln(stdout, "In Bash, run source <(iori completion bash). Press Tab for command names and resource types. Completion works offline and never reads credentials.")
	case "version":
		fmt.Fprintln(stdout, "Show the revision, platform and Go version of this CLI without contacting the API. Compare gitCommit with sourceRevision in release.json.")
	case "profile", "profile set":
		fmt.Fprintln(stdout, "For direct HTTPS access, use a trusted profile supplied by your operator. To use the installed profile instead, run iori admin attach --help.")
		fmt.Fprintln(stdout, "Use --trust-file by itself when the file already contains both Iori origins.")
	case "auth", "auth login":
		if mode == attachedConsoleHelp {
			fmt.Fprintf(stdout, "The console uses the installed Iori profile and loopback callback port %d. Open the displayed URL in your browser and confirm the code.\n", adminTunnelCallback)
			fmt.Fprintln(stdout, "Run auth login --acr 2 first. Use auth login --registration --acr 2 with the same user for projects and app registration.")
			fmt.Fprintln(stdout, "Use auth login --vault --acr 2 for secrets and configs.")
			if prefix == "auth" {
				fmt.Fprintln(stdout, "For registration, email verification and recovery, see help auth register.")
			}
		} else {
			fmt.Fprintln(stdout, "Create a user with iori auth register, or sign in with iori auth login --acr 2. Complete the required factors in the Kaname browser.")
			fmt.Fprintln(stdout, "Use --registration with the same user for projects and app registration. Use --vault for secrets and configs.")
		}
	case "auth register", "auth verify-email", "auth recover":
		fmt.Fprintln(stdout, "Run this command in a local terminal with an operator-supplied trusted profile. Enter passwords and codes in the hidden prompts.")
		switch prefix {
		case "auth register":
			fmt.Fprintln(stdout, "Use the address in your invitation if you have one. After an interruption, continue with iori auth verify-email. Sign in with iori auth login --acr 2 after verification.")
		case "auth verify-email":
			fmt.Fprintln(stdout, "Enter your current password and the code from your email. Add --resend to request a new code instead of using one already received.")
		case "auth recover":
			fmt.Fprintln(stdout, "Request recovery first. Run the same command with --complete to enter the emailed code and a new password.")
		}
	case "auth status":
		fmt.Fprintln(stdout, "Inspect saved credentials locally. Use --account with a Kaname ID or account/ID to compare their account claims to that account.")
		fmt.Fprintln(stdout, "An absent claim is shown separately. The API checks access when you request a resource.")
	case "context", "context use", "context current", "context clear":
		fmt.Fprintln(stdout, "Use get accounts -o name and get projects -o name to find exact IDs. Sign into the Iori and Kaname registration profiles as the same user.")
		fmt.Fprintln(stdout, "get apps and the first deployment with apply -f MANIFEST use the selected project. Use auth status --account ACCOUNT_ID to inspect signed account claims.")
		fmt.Fprintln(stdout, "Select an application in that project with context use --app app/NAME or --app app/ID. Then use get envs or refer to an environment as env/NAME. A new account, project or console session clears the application selection.")
		fmt.Fprintln(stdout, "Use context current to check your selection, or context clear to remove it. An attached console keeps its selection for the current session.")
	case "deploy", "apply":
		if prefix == "apply" {
			fmt.Fprintln(stdout, "For a new environment in an existing application, select its project with context use. Preview an EnvironmentDeployment manifest with apply -f MANIFEST --plan.")
			fmt.Fprintln(stdout, "Copy the printed apply command to confirm the two environment grants, register the environment and wait for revision 1. For a single ordinary Job in schema 1, the command saves revision 1 before assigning the controller. Repeat the same command in this session to recover an interrupted request.")
		}
		fmt.Fprintln(stdout, "To replace a declaration in an existing environment, use env/ENV_ID or --env ENV_ID and exactly one of -f, --filename or --spec.")
		fmt.Fprintln(stdout, "Validate the spec before deployment. After an interruption, continue the saved write with resume --intent-file PATH --wait and the original sign-in.")
		fmt.Fprintln(stdout, "Use --if-empty for the first revision in an environment. If another write wins, recover the original intent or use a different destination.")
		fmt.Fprintln(stdout, "Use --if-revision N to require the exact existing base before sending a change.")
		fmt.Fprintln(stdout, "If the original write reports a revision conflict, use spec export env/ENV_ID to read the current declaration and revision before editing again.")
		fmt.Fprintln(stdout, "Save the operation ID printed before the write. If the intent file is unavailable, sign in again with the original profile and account, then run operation get --id IOR_ID.")
	case "spec export":
		fmt.Fprintln(stdout, "Read the complete current declaration as JSON for apply. Use env/ENV_ID, env ENV_ID or --env ENV_ID.")
		fmt.Fprintln(stdout, "Use --revision N for a specific historical declaration. Use --out-file FILE to save the JSON to a private file.")
		fmt.Fprintln(stdout, "The revision is printed separately. When editing the current declaration, pass that number as --if-revision to apply.")
	case "audit", "audit list":
		fmt.Fprintln(stdout, "Read one authorized page of environment audit events as JSON. Use get events --for env/ENV_ID for a table.")
	case "copy":
		fmt.Fprintln(stdout, "To start a copy of a self-contained workload in a new environment, preview copy env/SOURCE --revision N --to app/DEST --name NAME --plan.")
		fmt.Fprintln(stdout, "Use env/NAME in the selected application and --to app/NAME in the selected project. With copy app, a named --from-env is resolved inside the specified source application.")
		fmt.Fprintln(stdout, "Use --reuse-image to select the saved image pins and --copy-command to allow source command and args. Supply destination choices in --connections FILE. Copy the command printed by the plan to confirm the two grants and wait for revision 1.")
		fmt.Fprintln(stdout, "Reserve a new environment or application from an exact source revision. For an application, select the environment to place first with --from-env. Copy other environments individually.")
		fmt.Fprintln(stdout, "For Kaname registration use the destination grants and resume with the original reservation. Save its operation ID before closing the console.")
		fmt.Fprintln(stdout, "After registration, use --into and --out-file to prepare a private declaration. Explicitly select --reuse-image and --copy-command for reviewed source fields, or supply destination fields in --connections.")
		fmt.Fprintln(stdout, "For web and worker, assign the controller before deploy --if-empty --wait. Use a new route, Secret and Config bindings and database orders where required.")
		fmt.Fprintln(stdout, "For a single ordinary Job in schema 1, supply a new runKey in --connections. Save revision 1 with deploy --if-empty, then request the first controller assignment after verifying the receipt.")
		fmt.Fprintln(stdout, "For a migration Job, also supply a new explicit databaseMigration in --connections and obtain a new database migration approval after assignment.")
		fmt.Fprintln(stdout, "If you already prepared the destination in a separate revision, pass its number with --if-revision to both copy and deploy.")
	case "stop", "start":
		fmt.Fprintln(stdout, "Change the current ordinary worker or web declaration while retaining its configured replica count. Use --revision N to require a specific current revision.")
		fmt.Fprintln(stdout, "The command waits for the saved revision by default. Stop confirms that its Pods are gone. Start confirms Ready on the restored revision.")
		fmt.Fprintln(stdout, "A stopped web app keeps its HTTPS address and certificate. Its backend stays unavailable until start.")
		fmt.Fprintln(stdout, "After an interruption, use resume --intent-file PATH --wait with the original intent.")
	case "account", "account create":
		fmt.Fprintln(stdout, "Create a team account with its own default project. Use the two IDs in the result to select the right project. Check access with get accounts and get projects --account ACCOUNT_ID.")
	case "member", "member invite":
		fmt.Fprintln(stdout, "Invite one person to the selected account. Sign in with auth login and auth login --registration at ACR 2. Grant project access separately.")
		fmt.Fprintln(stdout, "Use --email-file for a private single-line address. Reuse the same intent to read the original operation. A new invitation can extend the expiry and send another email.")
		fmt.Fprintln(stdout, "Use get member USER_ID --account ACCOUNT_ID with the IDs from the receipt to check current membership.")
		if inside {
			fmt.Fprintln(stdout, "Use put address to enter the email privately. Then run member invite --account ACCOUNT_ID --email-file address.")
		}
	case "grant", "grant create", "grant revoke":
		fmt.Fprintln(stdout, "Use grant create to give a colleague who has joined the account visibility into one project. Use grant revoke to remove that access. iam.project.view only grants project navigation. Application data requires separate permissions.")
		fmt.Fprintln(stdout, "For read-only diagnostics, choose --role iori.observer --app APP_ID --env ENV_ID. This permits status, assignment, top and ingress logs for the selected environment. The spec, secrets and configuration remain private.")
		fmt.Fprintln(stdout, "Use --role iori.operator --app APP_ID --env ENV_ID for operations on one confirmed environment. The application identifies its parent. Save the printed revoke command and the Kaname creation operation ID.")
		fmt.Fprintln(stdout, "Share the exact env/ENV_ID with the recipient for get env/ENV_ID, describe env/ENV_ID and status env/ENV_ID. Project and application lists have separate permissions.")
		fmt.Fprintln(stdout, "To revoke a team operator grant, sign in as its author and pass --account, --app and --env. Confirm the binding ID with --confirm.")
		fmt.Fprintln(stdout, "Use --role iori.database_migrator to let one active account member approve migrations for one PostgreSQL database. Pass the environment containing the database order and the exact --database database/SOURCE_ID from get databases --env DB_ENV_ID -o name.")
		fmt.Fprintln(stdout, "To revoke a database migrator grant, sign in as its author and pass the same Account, Project, App, source Environment and database. Confirm the binding ID with --confirm.")
		if inside {
			fmt.Fprintln(stdout, "For the controller and registration service account, use project grant --help.")
		} else {
			fmt.Fprintln(stdout, "For the controller and registration service account, open the admin console and use project grant --help.")
		}
		fmt.Fprintln(stdout, "Inspect access with get grants --project PROJECT_ID -o wide. After a change, use get grant/BINDING_ID --project PROJECT_ID. Reuse the same intent to recover an interrupted operation.")
		fmt.Fprintln(stdout, "To change a role, create the replacement grant and verify its binding. Then revoke the original grant by ID. If immediate removal is required, revoke the original first.")
	case "account status", "member status":
		fmt.Fprintln(stdout, "Read your original Kaname operation once. Sign in again as the same user after reconnecting. The result records the state when the operation finished.")
		if prefix == "member status" {
			fmt.Fprintln(stdout, "Use get member USER_ID --account ACCOUNT_ID with the IDs from the receipt to check current membership.")
		}
	case "project", "project create":
		fmt.Fprintln(stdout, "Select an account with get accounts. Reuse the original intent file to check an accepted operation without submitting it again.")
		if inside {
			fmt.Fprintln(stdout, "Keep this console open. Save the Kaname operation ID. After reconnecting, sign in again and use project status --operation IOP_ID. A new console cannot reuse the previous session's files.")
			fmt.Fprintln(stdout, "After creation, use help app create for the project and reservation grants.")
		}
	case "project status":
		fmt.Fprintln(stdout, "Check your original Kaname project creation with a single read. Pending and succeeded return 0. A failed operation prints the receipt and returns its error code.")
	case "top":
		fmt.Fprintln(stdout, "Show HTTP requests and 5xx responses per second, each measured over five minutes. Use env/ENV_ID or env ENV_ID.")
		fmt.Fprintln(stdout, "After context use --app app/NAME, use top env/NAME.")
		showEnvReferenceHelp(stdout, inside)
		fmt.Fprintln(stdout, "Default window 15m, step 1m. Use -o wide for UTC history or -o json for both verified series. A dash means no observation at that time.")
		fmt.Fprintln(stdout, "Use --resources for observed CPU and working-set memory of web and worker Pods. The current revision needs two ownership reports for the same Pods. The table includes the last sample time or the reason data is missing.")
		fmt.Fprintln(stdout, "For PostgreSQL, use top database REQUEST_ID --env env/NAME. See top database --help.")
	case "top database":
		fmt.Fprintln(stdout, "Select the request ID or database/SOURCE_ID from get databases. Use --env env/NAME in the selected application or --env ENV_ID.")
		fmt.Fprintln(stdout, "Shows the latest database size and cumulative PostgreSQL counters on the current primary. Counters can reset. Missing observations appear as a dash.")
		fmt.Fprintln(stdout, "Default window 15m. Use --since up to 24h, or Unix seconds within the past 7 days. Use -o wide for raw UTC history or -o json for all seven series.")
	case "describe app":
		fmt.Fprintln(stdout, "Show the application and its visible environments. Pass app/APP_ID or app APP_ID from get apps --project PROJECT_ID.")
		fmt.Fprintln(stdout, "Use describe app/NAME in the selected project.")
		fmt.Fprintln(stdout, "Use describe env/ENV_ID for component status and diagnostics.")
	case "describe", "describe env":
		fmt.Fprintln(stdout, "Show registration, the saved revision, its exact status and next action. Use env/ENV_ID or env ENV_ID.")
		fmt.Fprintln(stdout, "After context use --app app/NAME, use describe env/NAME.")
		fmt.Fprintln(stdout, "Add --resources to show verified CPU and memory for that revision.")
		fmt.Fprintln(stdout, "Use --observability to check application, build and ingress logs and both HTTP rates over one window. The summary shows each source's result and commands to repeat the reads.")
		fmt.Fprintln(stdout, "The default window is 5m. Use --since from 15s to 15m, or --start and --end in Unix seconds or RFC3339.")
		showEnvReferenceHelp(stdout, inside)
		showEnvDiagnosticsHelp(stdout, inside)
		if prefix == "describe" {
			fmt.Fprintln(stdout, "Use describe database --help for PostgreSQL order status.")
		}
	case "describe database":
		fmt.Fprintln(stdout, "Show the database owner's status and next action. Use the REQUEST ID or database/SOURCE_ID from get databases with the same --env.")
	case "database", "database migration", "database migration preview", "database migration approve":
		fmt.Fprintln(stdout, "Use the environment of the saved migration Job. Preview shows the exact Job revision, image and registered database.")
		fmt.Fprintln(stdout, "After review, pass the exact value sha256:... from TARGET DIGEST as --target-digest to approve. This records a time-limited decision.")
		fmt.Fprintln(stdout, "If the result is unknown, repeat with the printed --decision-id, the exact Job environment ID and the same digest. The original expiry applies.")
		showEnvReferenceHelp(stdout, inside)
	case "wait":
		fmt.Fprintln(stdout, "Wait for the owner to confirm PostgreSQL readiness for this database order. Use database/SOURCE_ID from get databases or database REQUEST_ID with the same --env.")
		fmt.Fprintln(stdout, "Use --timeout 0 for one check. The default timeout is 10m. An unavailable owner reader keeps PostgreSQL readiness unconfirmed.")
	case "operation", "operation get":
		fmt.Fprintln(stdout, "Read the receipt for a completed Iori operation. Use -o table to see its target and revision. Check a saved revision with status --env ENV_ID --revision N.")
		fmt.Fprintln(stdout, "After a disconnect use the original Iori installation and sign-in. A missing operation leaves the outcome unknown while the write may still be running.")
	case "status":
		fmt.Fprintln(stdout, "Use env/ENV_ID, env ENV_ID, --env ENV_ID or --env env/ENV_ID to select the target.")
		showEnvReferenceHelp(stdout, inside)
		fmt.Fprintln(stdout, "Use --watch to wait for a revision. Use --revision N to follow an exact revision.")
		fmt.Fprintln(stdout, "Use -o table for the revision and first reported reason, or -o wide for the desired revision and next action.")
		fmt.Fprintln(stdout, "Use describe env/ENV_ID for current environment diagnostics. Use -o json for details about the selected revision.")
	case "app create", "env create":
		if prefix == "app create" {
			fmt.Fprintln(stdout, "Select a project with context use --project project/ID. Sign in to both portals using auth login --acr 2 and auth login --registration --acr 2.")
			fmt.Fprintln(stdout, "Run app create --name NAME --env-name NAME --plan. A project owner or administrator can copy the confirmation command to request the listed Iori grants, register the application and enroll its federation.")
			fmt.Fprintln(stdout, "Repeat the confirmed command in the same session after an interruption. The result includes commands for image import and first apply.")
		}
		fmt.Fprintln(stdout, "A configured registration profile continues registration after reservation. Use --reserve-only to stop after reservation.")
		if inside {
			showReservationHelp(stdout, prefix)
		}
	case "resume":
		fmt.Fprintln(stdout, "Use the original intent file for a saved request. For an App or Env reservation, save the reservation receipt's .operation.id.")
		fmt.Fprintln(stdout, "For an interrupted declaration write, use resume --intent-file PATH --wait with the original profile and account. It keeps the original target and write precondition.")
		if inside {
			fmt.Fprintln(stdout, "Reattaching starts a new session with a fresh workspace.")
		}
		fmt.Fprintln(stdout, "If the declaration intent file is gone, read the saved operation ID with operation get --id IOR_ID.")
		fmt.Fprintln(stdout, "After reconnecting, sign in with the original user and the same primary and registration OAuth clients.")
		commandPrefix := "iori "
		if inside {
			commandPrefix = ""
		}
		fmt.Fprintf(stdout, "For workload registration, run %sauth login --acr 2 and %sauth login --registration --acr 2 first.\n", commandPrefix, commandPrefix)
		fmt.Fprintf(stdout, "Run %sresume --operation RESERVATION_OPERATION_ID. The confirmation operation ID cannot resume a reservation.\n", commandPrefix)
		fmt.Fprintln(stdout, "Iori checks the original Kaname operations before continuing. If the outcome is unknown, keep the journal and reservation ID. Do not issue another identity.")
	}
	return 0
}

func showEnvReferenceHelp(stdout io.Writer, inside bool) {
	prefix := "iori "
	if inside {
		prefix = ""
	}
	fmt.Fprintf(stdout, "Copy env/ENV_ID from %sget envs --app APP_ID -o name.\n", prefix)
}

func showEnvDiagnosticsHelp(stdout io.Writer, inside bool) {
	prefix := "iori "
	if inside {
		prefix = ""
	}
	fmt.Fprintf(stdout, "Check the exact revision with %sstatus env/ENV_ID --revision N.\n", prefix)
	fmt.Fprintf(stdout, "Read Iori audit events with %sget events --for env/ENV_ID.\n", prefix)
	fmt.Fprintf(stdout, "Read application logs with %slogs env/ENV_ID.\n", prefix)
	fmt.Fprintf(stdout, "With iori.observer, read ingress logs with %slogs env/ENV_ID --source ingress.\n", prefix)
	fmt.Fprintf(stdout, "See HTTP request and 5xx rates with %stop env/ENV_ID.\n", prefix)
}
