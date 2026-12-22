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
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/cliwait"
	dbmetrics "github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	appCreatePlanUsage = " --name NAME --env-name NAME (--plan | --confirm-grant PLAN)" + profileSelectionUsage + " [--timeout 10m] [-o table|json]"
	appCreateUsage     = " --project ID [--name NAME] [--env-name NAME] [--intent-file PATH] [--reserve-only]"
	envCreateUsage     = " --app ID [--name NAME] [--intent-file PATH] [--reserve-only]"
	eventsUsage        = " (--for env/ENV_ID | --env ENV_ID) [--page-size N] [--page-token TOKEN] [-o table|wide|json]"
)

const usage = `Usage:
  iori completion bash
  iori version [--client] [-o table|json]
  iori profile set NAME --trust-file PATH [--api-url HTTPS_ORIGIN --portal-url HTTPS_ORIGIN] [--ca-file PATH]
  iori profile set NAME --api-url HTTPS_ORIGIN --portal-url HTTPS_ORIGIN [--ca-file PATH]
  iori auth register [--email EMAIL]` + profileSelectionUsage + ` [-o table|json]
  iori auth verify-email [--email EMAIL] [--resend]` + profileSelectionUsage + ` [-o table|json]
  iori auth recover [--email EMAIL] [--complete]` + profileSelectionUsage + ` [-o table|json]
  iori auth login [--vault | --registration]` + profileSelectionUsage + ` [--acr ACR]` + manualCallbackUsage + `
  iori auth status [--account ACCOUNT_ID|account/ID]` + profileSelectionUsage + ` [-o table|json]
  iori context use --account account/ID [--project project/ID]` + profileSelectionUsage + ` [-o table|name|json]
  iori context use --project project/ID` + profileSelectionUsage + ` [-o table|name|json]
  iori context use --app app/NAME|app/ID [--project project/ID]` + profileSelectionUsage + ` [-o table|name|json]
  iori context current` + profileSelectionUsage + ` [-o table|name|json]
  iori context clear` + profileSelectionUsage + ` [-o table|json]
  iori get accounts | iori get projects [--account ACCOUNT_ID] [-o table|wide|name|json]
  iori get account ACCOUNT_ID | iori get project PROJECT_ID [-o table|wide|name|json]
  iori get member USER_ID --account ACCOUNT_ID [-o table|wide|name|json]
  iori get member/USER_ID --account ACCOUNT_ID [-o table|wide|name|json]
  iori get grants --project PROJECT_ID [-o table|wide|name|json]
  iori get grant BINDING_ID --project PROJECT_ID [-o table|wide|name|json]
  iori get apps [--project PROJECT_ID] | iori get envs --app APP_ID [-o table|wide|name|json]
  iori get envs | iori get env/NAME [-o table|wide|name|json]
  iori get app APP_ID | iori get env ENV_ID [-o table|wide|name|json]
  iori get assignment --env ENV_ID [-o table|wide|name|json]
  iori get revisions --env ENV_ID [-o table|wide|name|json]
  iori get revision N --env ENV_ID [-o table|wide|name|json]
  iori events` + eventsUsage + `
  iori get events` + eventsUsage + `
  iori get databases|secrets|configs --env ENV_ID [-o table|wide|name|json]
  iori get secret SECRET_ID | iori get config CONFIG_ID [-o table|wide|name|json]
  iori account create --name NAME [--intent-file PATH] [-o table|json]
  iori account status --operation OPERATION_ID [-o table|json]
  iori member invite --account ACCOUNT_ID (--email EMAIL | --email-file FILE) [--intent-file PATH] [-o table|json]
  iori member status --operation OPERATION_ID [-o table|json]
  iori grant create --account ACCOUNT_ID --project PROJECT_ID --user USER_ID --role iam.project.view [--intent-file PATH] [-o table|wide|json]
  iori grant create --account ACCOUNT_ID --project PROJECT_ID --user USER_ID --role ROLE --app APP_ID --env ENV_ID [--intent-file PATH] [-o table|wide|json]
  iori grant create --role iori.database_migrator --account ACCOUNT_ID --project PROJECT_ID --app APP_ID --env DB_ENV_ID --database database/SOURCE_ID --user member/USER_ID [--intent-file PATH] [-o table|wide|json]
  iori grant revoke BINDING_ID --project PROJECT_ID --confirm BINDING_ID [--intent-file PATH] [-o table|wide|json]
  iori grant revoke BINDING_ID --account ACCOUNT_ID --project PROJECT_ID --app APP_ID --env ENV_ID --confirm BINDING_ID [--intent-file PATH] [-o table|wide|json]
  iori grant revoke grant/BINDING_ID --account ACCOUNT_ID --project PROJECT_ID --app APP_ID --env DB_ENV_ID --database database/SOURCE_ID --confirm grant/BINDING_ID [--intent-file PATH] [-o table|wide|json]
  iori project create --account ACCOUNT_ID --name NAME [--intent-file PATH] [-o table|name|json]
  iori project status --operation OPERATION_ID` + profileSelectionUsage + ` [-o table|json]
  iori app list --project ID [--page-size N] [--page-token TOKEN] [--output json]
  iori env list --app ID [--page-size N] [--page-token TOKEN] [--output json]
  iori create app` + appCreatePlanUsage + `
  iori create app` + appCreateUsage + `
  iori app create` + appCreatePlanUsage + `
  iori app create` + appCreateUsage + `
  iori image import [--app app/NAME|app/APP_ID] (--source REGISTRY:PORT/iori/imports/NAME@sha256:DIGEST | --example notes)` + profileSelectionUsage + `
  iori create env` + envCreateUsage + `
  iori env create` + envCreateUsage + `
  iori delete env/ENV_ID --app app/APP_ID --if-revision N --confirm env/ENV_ID [-o table|name|json]
  iori copy env/SOURCE --revision N --to app/DEST --name NAME (--plan | --confirm-grant PLAN) [--reuse-image] [--copy-command] [--connections FILE] [--timeout 10m] [-o table|json]
  iori copy env/SOURCE --revision N --to app/DEST --name NAME [--intent-file PATH] [--reserve-only] [-o table|name|json]
  iori copy app/SOURCE --from-env env/SOURCE_ENV --revision N --to project/DEST --name NAME [--env-name NAME] [--intent-file PATH] [--reserve-only] [-o table|name|json]
  iori copy env/SOURCE --revision N --into env/DEST --out-file PATH [--if-revision N] [--reuse-image] [--copy-command] [--connections FILE] [-o table|name|json]
  iori env assign --env ID --controller ID --expected-generation N [--expected-spec-revision N] [--intent-file PATH]
  iori spec validate --env ID --spec FILE
  iori spec history --env ID [--page-size N] [--page-token TOKEN]
  iori spec show --env ID --revision N
  iori spec export env/ENV_ID [--revision N] [--out-file FILE]
  iori spec render notes env/NAME --stage order [--image IMAGE] [-o yaml|json] [--out-file FILE]
  iori spec render notes env/JOB_ENV --stage migration --database-env env/ORDER_ENV [--image IMAGE] [-o yaml|json] [--out-file FILE]
  iori spec render notes env/NAME --stage application --config config/ID --secret secret/ID [--image IMAGE] [--config-version N] [--secret-version N] [-o yaml|json] [--out-file FILE]
  iori audit list --env ID [--page-size N] [--page-token TOKEN]
  iori operation get --id ID [-o table|wide|json]
  iori describe app APP_ID [-o table|json]
  iori describe env ENV_ID [-o table|json]
  iori describe env/NAME [-o table|json]
  iori describe env/ENV_ID --resources [-o table|json]
  iori describe env/NAME --observability [--since 5m | --start UNIX --end UNIX] [--resources] [-o table|json]
  iori describe database REQUEST_ID --env ENV_ID [-o table|json]
  iori describe database/SOURCE_ID --env ENV_ID [-o table|json]
  iori wait --for=condition=Ready database/SOURCE_ID --env ENV_ID [--timeout 10m] [-o table|json]
  iori database migration preview --env env/NAME|env/ID` + profileSelectionUsage + ` [-o table|json]
  iori database migration approve --env env/NAME|env/ID --target-digest sha256:DIGEST [--decision-id UUID]` + profileSelectionUsage + ` [-o table|json]
  iori top env ENV_ID [--since 15m | --start UNIX --end UNIX] [--step 1m] [-o table|wide|json]
  iori top env/NAME [--since 15m] [-o table|wide|json]
  iori top env/ENV_ID --resources [-o table|wide|json]
  iori top database REQUEST_ID --env env/NAME|env/ENV_ID [--since 15m | --start UNIX --end UNIX] [-o table|wide|json]
  iori top database/SOURCE_ID --env env/NAME|env/ENV_ID [--since 15m] [-o table|wide|json]
  iori status env/ENV_ID [--revision N] [--watch --timeout 10m] [-o table|wide|json]
  iori status --env ENV_ID [--revision N] [--watch --timeout 10m] [-o table|wide|json]
` + logsUsage + `
  iori apply -f MANIFEST (--plan | --confirm-grant PLAN) [--timeout 10m] [-o table|json]
  iori apply env/ENV_ID -f FILE [--intent-file PATH] [--if-empty | --if-revision N | --write-precondition-file PATH] [--wait --timeout 10m]
  iori deploy env/ENV_ID -f FILE [--intent-file PATH] [--if-empty | --if-revision N | --write-precondition-file PATH] [--wait --timeout 10m]
  iori deploy --env ID --spec FILE [--intent-file PATH] [--if-empty | --if-revision N | --write-precondition-file PATH] [--wait --timeout 10m]
  iori stop env/ENV_ID [--revision N] [--intent-file PATH] [--wait=false] [--timeout 10m]
  iori start env/ENV_ID [--revision N] [--intent-file PATH] [--wait=false] [--timeout 10m]
  iori rollback --env ID --to N [--intent-file PATH] [--wait --timeout 10m]
  iori promote --from-env SRC --revision R --env DST --spec FILE [--intent-file PATH] [--wait --timeout 10m]
  iori resume --intent-file PATH [--wait --timeout 10m]
  iori resume --operation RESERVATION_OPERATION_ID
  iori secret list --env ID [--page-size N] [--page-token TOKEN]
  iori secret get --secret ID
  iori secret read --secret ID --version N --out-file PATH
  iori config list --env ID [--page-size N] [--page-token TOKEN]
  iori config get --config ID [--include-values --out-file PATH]
  iori secret create --env ID [--name NAME] --values-file FILE [--intent-file PATH]
  iori config create --env ID [--name NAME] --values-file FILE [--intent-file PATH]
  iori secret confirm-registration --operation ID
  iori config confirm-registration --operation ID
  iori secret update --secret ID --expected-version N --values-file FILE [--intent-file PATH]
  iori config update --config ID --expected-version N --values-file FILE [--intent-file PATH]
  iori secret delete --secret ID --expected-version N [--intent-file PATH]
  iori config delete --config ID --expected-version N [--intent-file PATH]
  iori admin --help
  iori kubelet-credential-provider --registry HOST[:PORT] [--carrier-image IMAGE@sha256:DIGEST]

Standard commands accept --profile NAME and -o json (or --output json).
Use iori help COMMAND for command-specific help.
For a first Kaname login, start with iori auth register. For an existing user, use iori auth login --acr 2.
For registering projects, applications and environments, also use iori auth login --registration --acr 2.
For protected Vault requests, sign in with iori auth login and iori auth login --vault.
For file credentials, set IORI_VAULT_TOKEN_FILE and IORI_VAULT_AUDIENCE.
Set IORI_VAULT_CLIENT_ID if the Vault token uses a separate human OAuth client.`

type command struct {
	name, profile, output, envID, specFile, revision, operationID, pageToken string
	intentFile, preconditionFile, fromEnv, parentID, resourceID              string
	inConsole                                                                bool
	resourceName                                                             string
	vaultID, vaultName, valuesFile, outFile, getHelpTopic                    string
	reservation                                                              ioriclient.ReservationWrite
	appOnboarding                                                            ioriclient.ReservationInput
	assignment                                                               ioriclient.AssignmentWrite
	catalogPage                                                              ioriclient.CatalogPage
	rollbackTo, sourceRevision, baseRevision, vaultVersion                   int64
	pageSize                                                                 int
	watch, wait, includeValues                                               bool
	resources                                                                bool
	observability                                                            describeObservationWindow
	reserveOnly, ifEmpty                                                     bool
	timeout                                                                  time.Duration
	login                                                                    loginOptions
	selfService                                                              selfServiceOptions
	contextScope                                                             contextScope
	logs                                                                     logOptions
	imageImport                                                              imageImportOptions
	databaseMigration                                                        databaseMigrationOptions
	copy                                                                     copyOptions
	firstApplyConfirmation                                                   string
	notesSpec                                                                notesSpecOptions
	teamAccount, teamGrantRole, teamDatabaseSource                           string
	teamGrantTarget                                                          ioriclient.ProjectObserverTarget
	expectedAccount                                                          string
	metrics                                                                  contract.Query
	databaseWindow                                                           dbmetrics.PublicWindow
	profileUpdate                                                            profileOptions
}

func main() {
	if filepath.Base(os.Args[0]) == kyvernoDockerHelper {
		os.Exit(runKyvernoDockerHelper(os.Args[1:], os.Stdin, os.Stdout, kyvernoVerifierTokenFile))
	}
	signals := []os.Signal{os.Interrupt}
	if len(os.Args) > 1 && (os.Args[1] == "admin" ||
		(len(os.Args) > 2 && os.Args[1] == "auth" && isSelfServiceCommand("auth "+os.Args[2]))) {
		signals = append(signals, syscall.SIGTERM)
	}
	ctx, stop := signal.NotifyContext(context.Background(), signals...)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) >= 2 && (args[len(args)-1] == "--help" || args[len(args)-1] == "-h") {
		if topic := consoleTopic(args[:len(args)-1]); topic != "" {
			showConsoleTopic(topic, stdout)
			return 0
		}
	}
	if len(args) > 0 {
		switch args[0] {
		case "project", "workload", "web":
			if len(args) >= 2 && args[0] == "project" && args[1] == "list" {
				fmt.Fprintln(stderr, "List projects with iori get projects or iori get projects --account ACCOUNT_ID. In the admin console, use project list.")
				return 2
			}
			if len(args) >= 2 && consoleTopic(args[:2]) != "" {
				fmt.Fprintln(stderr, "Run this command in the installed console. Connect with iori admin attach --port PORT console. Use iori admin attach --help for connection details.")
				return 2
			}
		case "completion":
			return runCompletion(args[1:], stdout, stderr)
		case "version", "--version":
			return runVersion(args[1:], localHelp, stdout, stderr)
		case "help":
			return showHelp(args[1:], localHelp, stdout, stderr)
		case "admin":
			return runAdmin(ctx, args[1:], os.Stdin, stdout, stderr)
		case "kubelet-credential-provider":
			return runKubeletCredentialProvider(args[1:], os.Stdin, stdout, stderr)
		case "install-kyverno-registry-helper":
			return runInstallKyvernoRegistryHelper(args[1:], stderr)
		}
	}
	return runStandardCommand(ctx, args, localHelp, stdout, stderr)
}

func runStandardCommand(ctx context.Context, args []string, mode helpMode, stdout, stderr io.Writer) int {
	cmd, err := parseCommand(args)
	if errors.Is(err, flag.ErrHelp) {
		return showParsedHelp(args, cmd, mode, stdout, stderr)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if mode == localHelp && isSelfServiceCommand(cmd.name) {
		return runLocalSelfService(ctx, cmd, os.Stdin, stdout, stderr)
	}
	cmd.inConsole = mode != localHelp
	return runParsedCommand(ctx, cmd, stdout, stderr)
}

func runParsedCommand(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	switch cmd.name {
	case "account create", "account status", "member invite", "member status":
		return runTeamCommand(ctx, cmd, stdout, stderr)
	case "project create":
		return runProjectCreate(ctx, cmd, stdout, stderr)
	case "project status":
		return runProjectStatus(ctx, cmd, stdout, stderr)
	case "account list", "project list":
		return runGetKanameCatalog(ctx, cmd, stdout, stderr)
	case "member get":
		return runGetAccountMember(ctx, cmd, stdout, stderr)
	case "grant create", "grant revoke":
		return runTeamGrant(ctx, cmd, stdout, stderr)
	case "grant get", "grant list":
		return runGetProjectGrant(ctx, cmd, stdout, stderr)
	case "env describe":
		return runDescribeEnvironment(ctx, cmd, stdout, stderr)
	case "auth status":
		return runAuthStatus(ctx, cmd, stdout, stderr)
	case "auth login":
		return runAuthLogin(ctx, cmd, stdout, stderr)
	case "auth register", "auth verify-email", "auth recover":
		fmt.Fprintln(stderr, "Run iori "+cmd.name+" in your local terminal with a trusted profile. The installed registration flow is described by iori admin attach --help.")
		return 2
	case "context use", "context current", "context clear":
		return runContextCommand(ctx, cmd, stdout, stderr)
	case "profile set":
		return runProfileSet(cmd, stdout, stderr)
	case "logs":
		return runLogs(ctx, cmd, stdout, stderr)
	case "spec export":
		return runSpecExport(ctx, cmd, stdout, stderr)
	case "spec render":
		return runNotesSpecRender(ctx, cmd, stdout, stderr)
	case "image import":
		return runImageImport(ctx, cmd, stdout, stderr)
	case "copy":
		return runCopy(ctx, cmd, stdout, stderr)
	case "delete":
		return runEnvironmentDeletion(ctx, cmd, stdout, stderr)
	case "apply first", "copy first":
		return runFirstDeployment(ctx, cmd, stdout, stderr)
	case "app onboarding":
		return runAppOnboarding(ctx, cmd, stdout, stderr)
	case "deploy", "rollback", "promote", "stop", "start", "resume", "app create", "env create", "env assign":
		return runMutation(ctx, cmd, stdout, stderr)
	case "secret list", "config list", "secret get", "config get", "secret read":
		return runVaultRead(ctx, cmd, stdout, stderr)
	case "secret create", "config create", "secret update", "config update", "secret delete", "config delete":
		return runVaultWrite(ctx, cmd, stdout, stderr)
	case "secret confirm-registration", "config confirm-registration":
		return runVaultRegistration(ctx, cmd, stdout, stderr)
	}
	var revision *int64
	if cmd.revision != "" {
		number := parseRevisionNumber(cmd.revision)
		if number == 0 {
			fmt.Fprintln(stderr, "invalid Iori revision")
			return 2
		}
		revision = &number
	}
	var err error
	var spec *ioriv1.ApplicationSpec
	if cmd.name == "spec validate" {
		spec, err = readSpec(cmd.specFile)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	mode := boundReads
	if cmd.name == "spec validate" {
		mode = singleExchange
	}
	scoped := readUsesContext(cmd)
	ctx, session, scope, code := openResourceSession(ctx, cmd.profile, mode, scoped, stderr)
	if code != 0 {
		return code
	}
	client := session.client
	defer client.CloseIdleConnections()
	if scoped {
		if meta, err := resolveContextRead(ctx, client, &scope, &cmd); err != nil {
			return reportContextNameError(stderr, meta, err)
		}
	}
	var result proto.Message
	var metadata ioriclient.ResponseMeta
	code = 0
	switch cmd.name {
	case "app describe":
		return runDescribeApplication(ctx, client, cmd, stdout, stderr)
	case "app get":
		result, metadata, err = client.GetApplication(ctx, cmd.resourceID)
	case "env get":
		result, metadata, err = client.GetEnvironmentForDisplay(ctx, cmd.resourceID)
	case "database list", "database get":
		return runGetDatabaseOrders(ctx, client, cmd, stdout, stderr)
	case "database describe", "database wait":
		return runDatabaseOrderStatus(ctx, client, cmd, stdout, stderr)
	case "database migration preview", "database migration approve":
		return runDatabaseMigration(ctx, session, cmd, stdout, stderr)
	case "assignment get":
		result, metadata, err = client.GetControllerAssignment(ctx, cmd.envID)
	case "top":
		return runTop(ctx, client, cmd, stdout, stderr)
	case "app list":
		result, metadata, err = client.ListApplications(ctx, cmd.parentID, cmd.catalogPage)
	case "env list":
		result, metadata, err = client.ListEnvironments(ctx, cmd.parentID, cmd.catalogPage)
	case "spec validate":
		result, metadata, err = client.ValidateSpec(ctx, cmd.envID, spec)
	case "revision list", "revision get":
		return runGetRevisions(ctx, client, cmd, revision, stdout, stderr)
	case "spec history":
		result, metadata, err = client.ListSpecRevisions(ctx, cmd.envID, int32(cmd.pageSize), cmd.pageToken)
	case "spec show":
		result, metadata, err = client.GetSpecRevision(ctx, cmd.envID, *revision)
	case "audit list", "event list":
		result, metadata, err = client.ListAuditEvents(ctx, cmd.envID, cmd.catalogPage)
	case "operation get":
		result, metadata, err = client.GetOperation(ctx, cmd.operationID)
	case "status":
		if !cmd.watch {
			result, metadata, err = client.GetRevisionStatus(ctx, cmd.envID, revision)
			break
		}
		var previous string
		watched, watchErr := cliwait.Wait(ctx, client, cmd.envID, revision, cliwait.Options{Timeout: cmd.timeout, Condition: cliwait.Converged, OnStatus: func(current cliwait.Result) {
			status := current.Status.GetState()
			if status != previous {
				fmt.Fprintf(stderr, "Revision %d is %s\n", current.Revision, status)
				previous = status
			}
		}})
		metadata, err, code = watched.Meta, watchErr, cliwait.ExitCode(watchErr)
		if watched.Status != nil {
			result = watched.Status
		}
	}
	if err != nil {
		writeRequestError(stderr, metadata, err)
		if code == 0 {
			return ioriclient.ExitCode(err)
		}
	}
	if result != nil {
		if scoped {
			if err := verifyContextRead(scope, cmd, result); err != nil {
				return reportContextNameError(stderr, metadata, err)
			}
		}
		var writeErr error
		switch cmd.name {
		case "assignment get":
			writeErr = writeAssignmentCatalog(stdout, cmd.output, result.(*ioriv1.AssignmentView))
		case "app get", "env get", "app list", "env list", "event list":
			writeErr = writeCatalogResult(stdout, stderr, cmd, result)
		case "status":
			writeErr = writeStatus(stdout, cmd.output, result.(*ioriv1.RevisionStatus))
		case "operation get":
			writeErr = writeOperation(stdout, cmd.output, result.(*operation.Operation))
		default:
			writeErr = writeResult(stdout, cmd.name, result)
		}
		if writeErr != nil {
			fmt.Fprintln(stderr, "cannot write the Iori response")
			return 1
		}
	}
	return code
}

func singleStringFlag(flags *commandFlags, name string, dst *string) {
	flags.Func(name, name, func(s string) error {
		if *dst != "" || s == "" {
			return errors.New("expected one nonempty value")
		}
		*dst = s
		return nil
	})
}

func canonicalCreationCommand(name string) string {
	switch name {
	case "create app":
		return "app create"
	case "create env":
		return "env create"
	default:
		return name
	}
}

func parseCommand(args []string) (command, error) {
	var cmd command
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		return cmd, flag.ErrHelp
	}
	cmd.name = args[0]
	args = args[1:]
	var parent string
	switch cmd.name {
	case "account", "member", "grant", "project", "app", "env", "create", "spec", "audit", "operation", "secret", "config", "auth", "profile", "context", "image":
		if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
			return cmd, flag.ErrHelp
		}
		parent = cmd.name
		cmd.name += " " + args[0]
		args = args[1:]
	}
	profile := os.Getenv("IORI_PROFILE")
	if profile == "" {
		profile = "default"
	}
	switch cmd.name {
	case "get", "describe", "events":
		return parseGet(args, profile, cmd.name)
	case "logs":
		return parseLogsCommand(args, profile)
	case "wait":
		return parseDatabaseWait(args, profile)
	case "database":
		return parseDatabaseMigration(args, profile)
	}
	flags := newCommandFlags(cmd.name)
	cmd.name = canonicalCreationCommand(cmd.name)
	// An explicit target keeps apply and deploy on the same ReplaceSpec path.
	isApply := cmd.name == "apply"
	if isApply {
		cmd.name = "deploy"
	}
	flags.StringVar(&cmd.profile, "profile", profile, "Iori profile")
	defaultOutput := "json"
	switch cmd.name {
	case "top", "copy", "delete", "account create", "account status", "member invite", "member status", "grant create", "grant revoke", "auth status", "auth register", "auth verify-email", "auth recover", "project create", "project status":
		defaultOutput = "table"
	case "spec render":
		defaultOutput = "yaml"
	case "context use", "context current", "context clear":
		defaultOutput = "table"
	}
	flags.StringVar(&cmd.output, "output", defaultOutput, "output format")
	flags.StringVar(&cmd.output, "o", defaultOutput, "output format")
	switch cmd.name {
	case "account create", "account status", "member invite", "member status":
		return parseTeamCommand(&cmd, flags, args)
	case "top":
		return parseTop(&cmd, flags, args)
	case "status":
		return parseStatus(&cmd, flags, args)
	case "copy":
		return parseCopy(&cmd, flags, args)
	case "delete":
		return parseEnvironmentDeletion(&cmd, flags, args)
	case "spec export":
		return parseSpecExport(&cmd, flags, args)
	case "spec render":
		return parseNotesSpecRender(&cmd, flags, args)
	case "stop", "start":
		return parseWorkloadState(&cmd, flags, args)
	case "grant create", "grant revoke":
		return parseTeamGrant(&cmd, flags, args)
	case "project create":
		return parseProjectCreate(&cmd, flags, args)
	case "project status":
		return parseProjectStatus(&cmd, flags, args)
	case "auth register", "auth verify-email", "auth recover":
		return parseSelfServiceCommand(&cmd, flags, args)
	case "context use", "context current", "context clear":
		return parseContextCommand(&cmd, flags, args)
	}
	if cmd.name == "auth status" {
		singleStringFlag(flags, "account", &cmd.expectedAccount)
		if err := flags.parse(args); err != nil {
			return cmd, err
		}
		if !profileName.MatchString(cmd.profile) {
			return cmd, flags.argumentError("invalid Iori profile name")
		}
		if cmd.expectedAccount != "" {
			cmd.expectedAccount = resourceArgument("account", cmd.expectedAccount)
			if !ids.IsValid(cmd.expectedAccount, "acc") {
				return cmd, flags.argumentError("expected a Kaname account ID or account/ID")
			}
		}
		return cmd, flags.validateOutput(cmd.output, "table", "json")
	}
	if cmd.name == "auth login" || cmd.name == "profile set" {
		return parseProfileCommand(&cmd, flags, args)
	}
	switch cmd.name {
	case "image import":
		return parseImageImportCommand(&cmd, flags, args)
	}
	if kind, action, ok := vaultCommand(cmd.name); ok {
		return parseVaultCommand(&cmd, flags, args, kind, action)
	}
	if cmd.name == "app create" || cmd.name == "env create" {
		return parseRegistrationCommand(&cmd, flags, args)
	}
	if cmd.name == "env assign" {
		return parseAssignmentCommand(&cmd, flags, args)
	}
	var rollbackTo string
	catalogList := cmd.name == "app list" || cmd.name == "env list"
	requiresEnv := !catalogList && cmd.name != "operation get" && cmd.name != "resume"
	var deployEnvs, deployFiles int
	var firstApplyPlan bool
	if cmd.name == "deploy" {
		flags.Func("env", "environment ID", func(value string) error { deployEnvs++; cmd.envID = value; return nil })
	} else if requiresEnv {
		flags.StringVar(&cmd.envID, "env", "", "environment ID")
	}
	switch cmd.name {
	case "app list", "env list":
		if cmd.name == "app list" {
			flags.StringVar(&cmd.parentID, "project", "", "project ID")
		} else {
			flags.StringVar(&cmd.parentID, "app", "", "application ID")
		}
		catalogFlags(flags, &cmd.catalogPage)
	case "spec validate":
		flags.StringVar(&cmd.specFile, "spec", "", "declaration file")
	case "spec history":
		flags.IntVar(&cmd.pageSize, "page-size", 0, "page size")
		flags.StringVar(&cmd.pageToken, "page-token", "", "page cursor")
	case "spec show":
		flags.StringVar(&cmd.revision, "revision", "", "revision number")
	case "audit list":
		catalogFlags(flags, &cmd.catalogPage)
	case "operation get":
		flags.StringVar(&cmd.operationID, "id", "", "operation ID")
	case "deploy", "rollback", "promote", "resume":
		flags.StringVar(&cmd.intentFile, "intent-file", "", "mutation recovery file")
		flags.BoolVar(&cmd.wait, "wait", false, "wait for the committed revision")
		flags.DurationVar(&cmd.timeout, "timeout", cliwait.DefaultTimeout, "wait timeout")
		switch cmd.name {
		case "deploy":
			for _, alias := range []string{"spec", "f", "filename"} {
				flags.Func(alias, "declaration file", func(value string) error { deployFiles++; cmd.specFile = value; return nil })
			}
			flags.StringVar(&cmd.preconditionFile, "write-precondition-file", "", "trusted write precondition file")
			flags.BoolVar(&cmd.ifEmpty, "if-empty", false, "write the first declaration only")
			singleStringFlag(flags, "if-revision", &cmd.revision)
			if isApply {
				flags.BoolVar(&firstApplyPlan, "plan", false, "preview a first environment deployment")
				singleStringFlag(flags, "confirm-grant", &cmd.firstApplyConfirmation)
			}
		case "resume":
			flags.StringVar(&cmd.operationID, "operation", "", "Iori registration reservation operation ID")
		case "rollback":
			flags.StringVar(&rollbackTo, "to", "", "historical revision number")
		case "promote":
			flags.StringVar(&cmd.fromEnv, "from-env", "", "source environment ID")
			flags.StringVar(&cmd.revision, "revision", "", "source revision number")
			flags.StringVar(&cmd.specFile, "spec", "", "target declaration file")
		}
	default:
		if parent != "" {
			return cmd, fmt.Errorf("unknown Iori subcommand. Use iori %s --help", parent)
		}
		return cmd, errors.New("unknown Iori command. Use iori --help")
	}
	if cmd.name == "deploy" {
		names, err := flags.parseArgs(args, true)
		if err != nil {
			return cmd, err
		}
		if deployEnvs > 1 || (deployEnvs == 1 && len(names) > 0) {
			return cmd, flags.argumentError("specify exactly one target environment with env/ENV_ID or --env ENV_ID")
		}
		if deployFiles > 1 {
			return cmd, flags.argumentError("specify one declaration file using -f, --filename or --spec")
		}
		if len(names) > 0 {
			if startsFlag(names[0]) {
				return cmd, flags.argumentError("unexpected positional argument")
			}
			if !jwsv1.ValidEnvironmentID(positionalEnvironmentID(names)) {
				return cmd, flags.argumentError("specify one environment as env/ENV_ID, env ENV_ID or --env ENV_ID")
			}
			cmd.envID = positionalEnvironmentID(names)
		}
		if isApply && (flagWasSet(flags, "plan") || flagWasSet(flags, "confirm-grant")) {
			if deployEnvs == 0 && len(names) == 0 && deployFiles == 1 {
				return parseFirstApply(cmd, flags, firstApplyPlan)
			}
			return cmd, flags.argumentError("--plan and --confirm-grant require apply -f MANIFEST without a separate target")
		}
	} else if err := flags.parse(args); err != nil {
		return cmd, err
	}
	formats := []string{"json"}
	if cmd.name == "operation get" {
		formats = []string{"table", "wide", "json"}
	}
	if err := flags.validateOutput(cmd.output, formats...); err != nil {
		return cmd, err
	}
	cmd.envID = resourceArgument("env", cmd.envID)
	cmd.fromEnv = resourceArgument("env", cmd.fromEnv)
	cmd.revision = resourceArgument("revision", cmd.revision)
	switch cmd.name {
	case "app list":
		cmd.parentID = resourceArgument("project", cmd.parentID)
	case "env list":
		cmd.parentID = resourceArgument("app", cmd.parentID)
	}
	var required string
	switch {
	case cmd.name == "app list" && cmd.parentID == "":
		required = "--project"
	case cmd.name == "env list" && cmd.parentID == "":
		required = "--app"
	case cmd.name == "operation get" && cmd.operationID == "":
		required = "--id"
	case cmd.name == "deploy" && cmd.envID == "":
		return cmd, flags.argumentError("specify the target as env/ENV_ID or --env ENV_ID")
	case cmd.name == "deploy" && cmd.specFile == "":
		return cmd, flags.argumentError("specify the declaration file with -f FILE or --spec FILE")
	case requiresEnv && cmd.envID == "":
		required = "--env"
	case (cmd.name == "spec validate" || cmd.name == "promote") && cmd.specFile == "":
		required = "--spec"
	case (cmd.name == "spec show" || cmd.name == "promote") && cmd.revision == "":
		required = "--revision"
	case cmd.name == "promote" && cmd.fromEnv == "":
		required = "--from-env"
	case cmd.name == "rollback" && rollbackTo == "":
		required = "--to"
	case cmd.name == "resume" && cmd.intentFile == "" && cmd.operationID == "":
		required = "--intent-file or --operation"
	}
	if required != "" {
		return cmd, flags.argumentError("missing required flag " + required)
	}
	if cmd.pageSize < 0 || cmd.pageSize > 100 {
		return cmd, flags.argumentError("--page-size must be from 0 to 100")
	}
	if cmd.timeout < 0 {
		return cmd, flags.argumentError("--timeout must be nonnegative")
	}
	if cmd.name == "deploy" {
		if cmd.revision != "" {
			cmd.baseRevision = parseRevisionNumber(cmd.revision)
			if cmd.baseRevision == 0 {
				return cmd, flags.argumentError("--if-revision requires a positive revision")
			}
		}
		if (cmd.ifEmpty && cmd.baseRevision > 0) || ((cmd.ifEmpty || cmd.baseRevision > 0) && cmd.preconditionFile != "") {
			return cmd, flags.argumentError("choose one of --if-empty, --if-revision or --write-precondition-file")
		}
	}
	if cmd.name == "resume" && cmd.operationID != "" &&
		(cmd.intentFile != "" || cmd.wait || !ids.IsValid(cmd.operationID, "ior")) {
		return cmd, flags.argumentError("resume --operation requires a reservation ID and cannot use --intent-file or --wait")
	}
	if requiresEnv && cmd.name != "promote" && !jwsv1.ValidEnvironmentID(cmd.envID) {
		return cmd, errors.New("invalid Iori environment ID")
	}
	if cmd.name == "app list" && !jwsv1.ValidID(cmd.parentID) {
		return cmd, errors.New("invalid Iori project ID")
	}
	if cmd.name == "env list" && !jwsv1.ValidApplicationID(cmd.parentID) {
		return cmd, errors.New("invalid Iori application ID")
	}
	var emptyPathFlag, invalidRecoveryFlag bool
	flags.Visit(func(f *flag.Flag) {
		if cmd.name == "resume" && ((f.Name == "operation" && cmd.operationID == "") ||
			(cmd.operationID != "" && (f.Name == "wait" || f.Name == "timeout"))) {
			invalidRecoveryFlag = true
		}
		if (f.Name == "intent-file" || f.Name == "write-precondition-file") && f.Value.String() == "" {
			emptyPathFlag = true
		}
	})
	if emptyPathFlag {
		return cmd, errors.New("an explicit Iori file flag requires a path")
	}
	if invalidRecoveryFlag {
		return cmd, flags.argumentError("resume --operation requires a reservation ID and cannot use --wait or --timeout")
	}
	if cmd.name == "rollback" {
		number := parseRevisionNumber(resourceArgument("revision", rollbackTo))
		if number == 0 {
			return cmd, errors.New("invalid Iori rollback revision")
		}
		cmd.rollbackTo = number
	}
	if cmd.name == "promote" {
		if !validPromotionEnvironmentID(cmd.fromEnv) || !validPromotionEnvironmentID(cmd.envID) || cmd.fromEnv == cmd.envID {
			return cmd, errors.New("Iori promotion requires two different environment IDs")
		}
		number := parseRevisionNumber(cmd.revision)
		if number == 0 {
			return cmd, errors.New("invalid Iori promotion source revision")
		}
		cmd.sourceRevision = number
	}
	return cmd, nil
}

func parseStatus(cmd *command, flags *commandFlags, args []string) (command, error) {
	var suppliedEnv bool
	flags.Func("env", "environment ID or env/ENV_ID", func(value string) error {
		suppliedEnv = true
		cmd.envID = resourceArgument("env", value)
		return nil
	})
	flags.StringVar(&cmd.revision, "revision", "", "revision number")
	flags.BoolVar(&cmd.watch, "watch", false, "wait for the exact revision")
	flags.DurationVar(&cmd.timeout, "timeout", 10*time.Minute, "watch timeout")

	names, err := flags.parseArgs(args, true)
	if err != nil {
		return *cmd, err
	}
	if err := flags.validateOutput(cmd.output, "table", "wide", "json"); err != nil {
		return *cmd, err
	}
	if len(names) > 0 {
		if suppliedEnv {
			return *cmd, flags.argumentError("use either a positional environment reference or --env")
		}
		cmd.envID = positionalEnvironmentID(names)
	} else if cmd.envID == "" {
		return *cmd, flags.argumentError("missing required flag --env or positional environment reference env/ENV_ID")
	}
	if cmd.timeout < 0 {
		return *cmd, flags.argumentError("--timeout must be nonnegative")
	}
	if !jwsv1.ValidEnvironmentID(cmd.envID) {
		return *cmd, flags.argumentError("specify one environment as env/ENV_ID, env ENV_ID or --env ENV_ID")
	}
	cmd.revision = resourceArgument("revision", cmd.revision)
	return *cmd, nil
}

func positionalEnvironmentID(args []string) string {
	switch len(args) {
	case 1:
		kind, id, _ := strings.Cut(args[0], "/")
		if getResourceKind(kind) == "env" {
			return id
		}
	case 2:
		if getResourceKind(args[0]) == "env" {
			return args[1]
		}
	}
	return ""
}

func parseRevisionNumber(raw string) int64 {
	number, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || number < 1 || strconv.FormatInt(number, 10) != raw {
		return 0
	}
	return number
}

const declarationFileLimit = 256 << 10

func readSpec(path string) (*ioriv1.ApplicationSpec, error) {
	raw, format, err := readDeclarationJSON(path)
	if err != nil {
		return nil, err
	}
	value, err := decodeApplicationSpec(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid Iori declaration %s", format)
	}
	return value, nil
}

func readDeclarationJSON(path string) ([]byte, string, error) {
	const limit = declarationFileLimit
	info, err := os.Stat(path)
	if err != nil {
		return nil, "", errors.New("cannot read the Iori declaration")
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, "", errors.New("invalid Iori declaration file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, "", errors.New("cannot read the Iori declaration")
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, "", errors.New("invalid Iori declaration file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) > limit {
		return nil, "", errors.New("invalid Iori declaration file")
	}
	specFormat := "JSON"
	if extension := strings.ToLower(filepath.Ext(path)); extension == ".yaml" || extension == ".yml" {
		specFormat = "YAML"
		raw, err = readSpecYAML(raw)
		if err != nil || len(raw) > limit {
			return nil, "", errDeclarationYAML
		}
	}
	return raw, specFormat, nil
}

func decodeApplicationSpec(raw []byte) (*ioriv1.ApplicationSpec, error) {
	value := new(ioriv1.ApplicationSpec)
	if wirejson.Validate(raw, value.ProtoReflect().Descriptor()) != nil || (protojson.UnmarshalOptions{RecursionLimit: 32}).Unmarshal(raw, value) != nil {
		return nil, errors.New("invalid Iori application declaration")
	}
	return value, nil
}

func writeResult(out io.Writer, commandName string, result proto.Message) error {
	data, err := commandJSON(result)
	if err != nil {
		return err
	}
	if commandName == "operation get" {
		return json.NewEncoder(out).Encode(struct {
			Operation json.RawMessage `json:"operation"`
		}{Operation: data})
	}
	_, err = out.Write(append(data, '\n'))
	return err
}

func commandJSON(result proto.Message) ([]byte, error) {
	if status, ok := result.(*ioriv1.RevisionStatus); ok {
		return revisionStatusJSON(status)
	}
	switch result.(type) {
	case *ioriv1.ListApplicationsResponse, *ioriv1.ListEnvironmentsResponse, *ioriv1.ListSecretsResponse, *ioriv1.ListConfigsResponse:
		return (protojson.MarshalOptions{EmitDefaultValues: true}).Marshal(result)
	}
	data, err := protojson.Marshal(result)
	if err != nil {
		return nil, err
	}
	var requiredArray string
	switch result.(type) {
	case *ioriv1.ListSpecRevisionsResponse:
		requiredArray = "specRevisions"
	case *ioriv1.ListAuditEventsResponse:
		requiredArray = "auditEvents"
	case *ioriv1.SpecSnapshot:
		requiredArray = "componentFingerprints"
	}
	withSpec, hasSpec := result.(interface {
		GetSpec() *ioriv1.ApplicationSpec
	})
	if !hasSpec && requiredArray == "" {
		return data, nil
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		return nil, err
	}
	if requiredArray != "" && object[requiredArray] == nil {
		object[requiredArray] = json.RawMessage(`[]`)
	}
	if hasSpec {
		encoded, err := ioriclient.EncodeSpec(withSpec.GetSpec())
		if err != nil {
			return nil, err
		}
		object["spec"] = encoded
	}
	return json.Marshal(object)
}

func revisionStatusJSON(status *ioriv1.RevisionStatus) ([]byte, error) {
	// Diagnostics and arrays nested in present observations are required by
	// the wire contract, even when the protobuf lists are empty.
	data, err := (protojson.MarshalOptions{EmitDefaultValues: true}).Marshal(status)
	if err != nil || len(status.GetLatestServingObservations()) != 0 {
		return data, err
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		return nil, err
	}
	delete(object, "latestServingObservations")
	return json.Marshal(object)
}
