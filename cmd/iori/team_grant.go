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

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func parseTeamGrant(cmd *command, flags *commandFlags, args []string) (command, error) {
	bad := flags.argumentError("invalid " + cmd.name + " options")
	var role, confirm, database string
	singleStringFlag(flags, "account", &cmd.teamAccount)
	singleStringFlag(flags, "project", &cmd.parentID)
	singleStringFlag(flags, "app", &cmd.teamGrantTarget.ApplicationID)
	singleStringFlag(flags, "env", &cmd.teamGrantTarget.EnvironmentID)
	singleStringFlag(flags, "database", &database)
	singleStringFlag(flags, "intent-file", &cmd.intentFile)
	if cmd.name == "grant create" {
		singleStringFlag(flags, "user", &cmd.resourceID)
		singleStringFlag(flags, "role", &role)
	} else {
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			cmd.resourceID = resourceArgument("grant", args[0])
			args = args[1:]
		}
		singleStringFlag(flags, "confirm", &confirm)
	}
	if err := flags.parse(args); err != nil {
		return *cmd, err
	}
	if err := flags.validateOutput(cmd.output, "table", "wide", "json"); err != nil {
		return *cmd, err
	}
	cmd.parentID = resourceArgument("project", cmd.parentID)
	cmd.teamAccount = resourceArgument("account", cmd.teamAccount)
	cmd.teamGrantTarget.ApplicationID = resourceArgument("app", cmd.teamGrantTarget.ApplicationID)
	cmd.teamGrantTarget.EnvironmentID = resourceArgument("env", cmd.teamGrantTarget.EnvironmentID)
	if !profileName.MatchString(cmd.profile) || !ids.IsValid(cmd.parentID, "prj") {
		return *cmd, bad
	}
	if database != "" {
		cmd.teamDatabaseSource, _ = strings.CutPrefix(database, "database/")
		if !validTeamDatabaseReference(database) {
			return *cmd, flags.argumentError("expected one --database database/SOURCE_ID from get databases")
		}
	}
	cmd.teamGrantRole = ioriclient.ProjectGrantViewerRole
	if cmd.name == "grant create" {
		cmd.resourceID = resourceArgument("member", cmd.resourceID)
		if !ids.IsValid(cmd.teamAccount, "acc") || !ids.IsValid(cmd.resourceID, "usr") {
			return *cmd, bad
		}
		cmd.teamGrantRole = teamGrantRoleID(role)
		if cmd.teamGrantRole == "" || (cmd.teamGrantRole == ioriclient.ProjectGrantDatabaseMigratorRole) != (database != "") {
			return *cmd, bad
		}
		if cmd.teamGrantRole != ioriclient.ProjectGrantViewerRole && !cmd.teamGrantTarget.Valid() ||
			cmd.teamGrantRole == ioriclient.ProjectGrantViewerRole && cmd.teamGrantTarget != (ioriclient.ProjectObserverTarget{}) {
			return *cmd, bad
		}
		return *cmd, nil
	}
	confirm = resourceArgument("grant", confirm)
	if !ids.IsValid(cmd.resourceID, "acb") || confirm != cmd.resourceID {
		return *cmd, errors.New("inspect the binding with iori get grant/BINDING_ID --project PROJECT_ID. Confirm revocation with the same --confirm BINDING_ID")
	}
	if cmd.teamAccount != "" || cmd.teamGrantTarget != (ioriclient.ProjectObserverTarget{}) || database != "" {
		if !ids.IsValid(cmd.teamAccount, "acc") || !cmd.teamGrantTarget.Valid() {
			return *cmd, errors.New("scoped grant revocation requires --account ACCOUNT_ID --app APP_ID --env ENV_ID")
		}
		cmd.teamGrantRole = ioriclient.ProjectGrantOperatorRole
		if database != "" {
			cmd.teamGrantRole = ioriclient.ProjectGrantDatabaseMigratorRole
		}
	}
	return *cmd, nil
}

func validTeamDatabaseReference(ref string) bool {
	sourceID, typed := strings.CutPrefix(ref, "database/")
	return typed && databaseidentity.ValidSourceID(sourceID)
}

// Command parsing and the terminal editor expose the same finite role set.
func teamGrantRoleID(role string) string {
	for _, id := range []string{ioriclient.ProjectGrantViewerRole, ioriclient.ProjectGrantObserverRole,
		ioriclient.ProjectGrantOperatorRole, ioriclient.ProjectGrantDatabaseMigratorRole} {
		if grantRoleName(id) == role {
			return id
		}
	}
	return ""
}

func runTeamGrant(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	operator := cmd.teamGrantRole == ioriclient.ProjectGrantOperatorRole
	migrator := cmd.teamGrantRole == ioriclient.ProjectGrantDatabaseMigratorRole
	databaseTarget := cmd.teamDatabaseGrantTarget()
	if operator || migrator {
		ctx = context.WithValue(ctx, registrationAccountKey{}, cmd.teamAccount)
	}
	catalog, err := openKanameCatalog(ctx, cmd.profile)
	if err != nil {
		return reportCatalogError(stderr, teamGrantLoginHint(cmd.profile, err))
	}
	defer catalog.kaname.CloseIdleConnections()
	client, subject := catalog.kaname, "user:"+catalog.userID
	create := cmd.name == "grant create"
	if create && cmd.resourceID == catalog.userID {
		fmt.Fprintln(stderr, "Choose a different user who has joined the selected account.")
		return 2
	}
	observer := cmd.teamGrantRole == ioriclient.ProjectGrantObserverRole
	inputs := []string{cmd.teamAccount, cmd.parentID, cmd.resourceID, cmd.teamGrantRole}
	if cmd.teamGrantTarget.Valid() {
		inputs = append(inputs, cmd.teamGrantTarget.ApplicationID, cmd.teamGrantTarget.EnvironmentID)
	}
	if migrator {
		inputs = append(inputs, databaseTarget.SourceID)
	}
	intent, err := newTeamIntent(ctx, cmd, catalog, inputs...)
	if err != nil {
		return reportCatalogError(stderr, err)
	}
	err = intent.read(cmd.name)
	if errors.Is(err, os.ErrNotExist) {
		writeCtx := ioriclient.WithTeamGrantPostGuard(ctx, intent.claim)
		ticket, startErr := startTeamGrant(writeCtx, catalog, subject, cmd)
		switch {
		case errors.Is(startErr, trustedfile.ErrExists):
			// Another invocation won the POST. Use its receipt if available.
			err = intent.read(cmd.name)
		case startErr != nil:
			if !intent.fresh {
				code := reportCatalogError(stderr, teamGrantLoginHint(cmd.profile, startErr))
				fmt.Fprintln(stderr, "No grant request was sent by this command. After resolving the cause, repeat the same command.")
				return code
			}
			if errors.Is(startErr, ioriclient.ErrAmbiguous) {
				return reportGrantStop(stderr, cmd, 0)
			}
			code := ioriclient.ExitCode(startErr)
			if intent.recordOutcome(cmd.name, "", "", "", code) != nil {
				fmt.Fprintln(stderr, errTeamIntent)
			}
			fmt.Fprintln(stderr, teamGrantLoginHint(cmd.profile, startErr))
			return reportGrantStop(stderr, cmd, code)
		default:
			err = intent.recordTeamOutcome(cmd.name, teamIntentRecord{
				OperationID: ticket.OperationID, ResourceID: ticket.BindingID, ObserverRevocation: ticket.ObserverRevocation,
			})
			if err != nil {
				fmt.Fprintln(stderr, errTeamIntent)
				printGrantRecovery(stderr, cmd, ticket)
				return 10
			}
		}
	}
	if err != nil {
		return reportCatalogError(stderr, errTeamIntent)
	}
	ticket := ioriclient.KanameProjectGrantTicket{
		OperationID: intent.record.OperationID, BindingID: intent.record.ResourceID, ObserverRevocation: intent.record.ObserverRevocation,
	}
	if ticket.OperationID == "" {
		return reportGrantStop(stderr, cmd, intent.record.Exit)
	}
	if !create && ticket.BindingID != cmd.resourceID {
		return reportCatalogError(stderr, errTeamIntent)
	}
	// Publish the durable reference before polling, even when the
	// interactive user requested a JSON receipt.
	printGrantRecovery(stderr, cmd, ticket)
	err = waitKanameOperation(ctx, func(pollCtx context.Context) (bool, error) {
		switch {
		case migrator && create:
			return client.PollTeamProjectDatabaseMigratorGrant(pollCtx, subject, cmd.parentID, cmd.resourceID, databaseTarget, ticket)
		case migrator:
			return client.PollTeamProjectDatabaseMigratorGrantRevoke(pollCtx, subject, cmd.parentID, databaseTarget, ticket)
		case operator && create:
			return client.PollTeamProjectOperatorGrant(pollCtx, subject, cmd.parentID, cmd.resourceID, cmd.teamGrantTarget.EnvironmentID, ticket)
		case operator:
			return client.PollTeamProjectOperatorGrantRevoke(pollCtx, subject, cmd.parentID, cmd.teamGrantTarget, ticket)
		case observer:
			return client.PollTeamProjectObserverGrant(pollCtx, subject, cmd.parentID, cmd.resourceID, cmd.teamGrantTarget, ticket)
		case create:
			return client.PollTeamProjectGrant(pollCtx, subject, cmd.parentID, cmd.resourceID, ticket)
		default:
			return client.PollTeamProjectGrantRevoke(pollCtx, subject, cmd.parentID, ticket)
		}
	})
	if err != nil {
		if errors.Is(err, ioriclient.ErrProjectGrantConflict) {
			fmt.Fprintf(stderr, "An exact grant already exists. Check iori get grants --project %s -o wide before issuing another grant.\n", cmd.parentID)
			return 6
		}
		return reportCatalogError(stderr, teamGrantLoginHint(cmd.profile, err))
	}
	// A completed receipt describes a past mutation. Read today's state,
	// including a possible later revocation, before reporting to the caller.
	details, err := readTeamGrant(ctx, client, subject, cmd.parentID, ticket.BindingID, create)
	if err != nil {
		return reportCatalogError(stderr, teamGrantLoginHint(cmd.profile, err))
	}
	if !matchesTeamGrant(cmd, subject, details, ticket) {
		fmt.Fprintln(stderr, "The current binding does not match the verified project grant.")
		return 1
	}
	var revokeCommand string
	if (operator || migrator) && create && details.Status == "ACTIVE" {
		revokeCommand = fmt.Sprintf("iori grant revoke %s --account %s --project %s --app %s --env %s",
			ticket.BindingID, cmd.teamAccount, cmd.parentID, cmd.teamGrantTarget.ApplicationID, cmd.teamGrantTarget.EnvironmentID)
		if migrator {
			revokeCommand += " --database database/" + databaseTarget.SourceID
		}
		revokeCommand += " --confirm " + ticket.BindingID
		if adminTunnelWorkspace(ctx) == "" {
			revokeCommand += " --profile " + cmd.profile
		}
	}
	if cmd.output == "json" {
		err = json.NewEncoder(stdout).Encode(struct {
			OperationID string                               `json:"operationId"`
			Grant       ioriclient.KanameProjectGrantDetails `json:"grant"`
			Revoke      string                               `json:"revokeCommand,omitempty"`
		}{ticket.OperationID, details, revokeCommand})
	} else {
		err = writeProjectGrant(stdout, cmd.output, details)
		if err == nil && revokeCommand != "" {
			_, err = fmt.Fprintf(stdout, "Kaname creation operation %s\nRevoke with %s\n", ticket.OperationID, revokeCommand)
		}
	}
	if err != nil {
		return reportGrantOutput(stderr, err)
	}
	if (create && details.Status != "ACTIVE") || (!create && details.Status != "REVOKED") {
		if cmd.output != "json" || adminTunnelWorkspace(ctx) == "" {
			fmt.Fprintln(stderr, "The current binding state differs from the requested state. Check for subsequent changes before issuing a new intent.")
		}
		return 6
	}
	return 0
}

func startTeamGrant(ctx context.Context, catalog *projectCatalog, subject string, cmd command) (ioriclient.KanameProjectGrantTicket, error) {
	if cmd.teamGrantTarget.Valid() {
		return startTeamEnvironmentGrant(ctx, catalog, subject, cmd)
	}
	if cmd.name == "grant create" {
		return catalog.kaname.StartTeamProjectGrant(ctx, subject, cmd.teamAccount, cmd.parentID, cmd.resourceID)
	}
	return catalog.kaname.StartTeamProjectGrantRevoke(ctx, subject, cmd.parentID, cmd.resourceID)
}

func startTeamEnvironmentGrant(ctx context.Context, catalog *projectCatalog, subject string, cmd command) (ioriclient.KanameProjectGrantTicket, error) {
	primary, err := ioriclient.New(ioriclient.Config{
		Origin: catalog.primary.APIURL, CAFile: catalog.primary.CAFile, Credentials: catalog.primaryCredentials,
		RetryRateLimitedReads: true,
	})
	if err != nil {
		return ioriclient.KanameProjectGrantTicket{}, err
	}
	defer primary.CloseIdleConnections()
	if cmd.teamGrantRole == ioriclient.ProjectGrantDatabaseMigratorRole {
		target := cmd.teamDatabaseGrantTarget()
		if cmd.name == "grant revoke" {
			return catalog.kaname.StartTeamProjectDatabaseMigratorGrantRevoke(ctx, primary, subject, cmd.teamAccount, cmd.parentID, cmd.resourceID, target)
		}
		return catalog.kaname.StartTeamProjectDatabaseMigratorGrant(ctx, primary, subject, cmd.teamAccount, cmd.parentID, cmd.resourceID, target)
	}
	if cmd.name == "grant revoke" {
		return catalog.kaname.StartTeamProjectOperatorGrantRevoke(ctx, primary, subject, cmd.teamAccount, cmd.parentID, cmd.resourceID, cmd.teamGrantTarget)
	}
	if cmd.teamGrantRole == ioriclient.ProjectGrantOperatorRole {
		return catalog.kaname.StartTeamProjectOperatorGrant(ctx, primary, subject, cmd.teamAccount, cmd.parentID, cmd.resourceID, cmd.teamGrantTarget)
	}
	return catalog.kaname.StartTeamProjectObserverGrant(ctx, primary, subject, cmd.teamAccount, cmd.parentID, cmd.resourceID, cmd.teamGrantTarget)
}

func (cmd command) teamDatabaseGrantTarget() ioriclient.ProjectDatabaseMigratorTarget {
	return ioriclient.ProjectDatabaseMigratorTarget{ProjectObserverTarget: cmd.teamGrantTarget, SourceID: cmd.teamDatabaseSource}
}

func teamGrantLoginHint(profile string, err error) error {
	var mismatch *credentialAccountMismatch
	if errors.As(err, &mismatch) && mismatch.expected != "" {
		flag := ""
		if mismatch.session == "Registration" {
			flag = "--registration"
		}
		return fmt.Errorf("%w. %s %s Recheck with iori auth status --account account/%s --profile %s",
			err, describeCredentialAccountMismatch(mismatch.session, mismatch.active, mismatch.expected),
			accountLoginInstruction(profile, flag, mismatch.expected), mismatch.expected, profile)
	}
	if errors.Is(err, ioriclient.ErrOperatorPreflightAuthentication) || errors.Is(err, ioriclient.ErrDatabaseMigratorPreflightAuthentication) {
		return fmt.Errorf("%w. Run iori auth login --profile %s", err, profile)
	}
	return catalogLoginHint(profile, err)
}

func matchesTeamGrant(cmd command, subject string, details ioriclient.KanameProjectGrantDetails, ticket ioriclient.KanameProjectGrantTicket) bool {
	if cmd.teamGrantRole == ioriclient.ProjectGrantOperatorRole {
		return cmd.teamGrantTarget.MatchesTeamProjectOperatorGrant(details, subject) &&
			(cmd.name == "grant revoke" || details.SubjectID == cmd.resourceID)
	}
	if cmd.teamGrantRole == ioriclient.ProjectGrantDatabaseMigratorRole {
		return cmd.teamDatabaseGrantTarget().MatchesBinding(details, subject) &&
			(cmd.name == "grant revoke" || details.SubjectID == cmd.resourceID)
	}
	if cmd.name == "grant revoke" {
		return details.MatchesTeamProjectRevocation(ticket)
	}
	if details.SubjectType != "user" || details.SubjectID != cmd.resourceID {
		return false
	}
	if cmd.teamGrantTarget.Valid() {
		return cmd.teamGrantTarget.MatchesBinding(details, subject)
	}
	return details.RoleID == ioriclient.ProjectGrantViewerRole
}

// Kaname commits the new binding before publishing the creator's v_get
// relation. Retry only this exact read following a verified create receipt.
func readTeamGrant(ctx context.Context, client *ioriclient.ChildRegistrationClient, subject, project, binding string, created bool) (ioriclient.KanameProjectGrantDetails, error) {
	details, err := client.GetKanameProjectGrant(ctx, subject, project, binding)
	if !created || ioriclient.ExitCode(err) != 4 {
		return details, err
	}
	retry, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for _, delay := range []time.Duration{150 * time.Millisecond, 350 * time.Millisecond, time.Second, 2 * time.Second} {
		select {
		case <-retry.Done():
			if ctx.Err() != nil {
				return details, ctx.Err()
			}
			return details, err
		case <-time.After(delay):
		}
		details, err = client.GetKanameProjectGrant(retry, subject, project, binding)
		if ioriclient.ExitCode(err) != 4 {
			break
		}
	}
	return details, err
}

func printGrantRecovery(stderr io.Writer, cmd command, t ioriclient.KanameProjectGrantTicket) {
	fmt.Fprintf(stderr, "Kaname operation %s. Check iori get grant/%s --project %s --profile %s\n", t.OperationID, t.BindingID, cmd.parentID, cmd.profile)
}

func reportGrantStop(stderr io.Writer, cmd command, code int) int {
	if code == 0 {
		fmt.Fprintln(stderr, "The outcome is unknown. This intent will not submit the request again.")
		code = 10
	} else {
		fmt.Fprintln(stderr, "This request stopped. After resolving the cause, use a new --intent-file.")
	}
	if cmd.name == "grant revoke" {
		fmt.Fprintf(stderr, "Check iori get grant/%s --project %s\n", cmd.resourceID, cmd.parentID)
	} else {
		fmt.Fprintf(stderr, "Check iori get grants --project %s -o wide and confirm that the recipient has joined the account.\n", cmd.parentID)
	}
	return code
}
