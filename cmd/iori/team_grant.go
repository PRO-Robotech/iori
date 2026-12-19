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
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func parseTeamGrant(cmd *command, flags *flag.FlagSet, args []string) (command, error) {
	bad := fmt.Errorf("invalid arguments. Use iori %s --help", cmd.name)
	var role, confirm string
	singleStringFlag(flags, "project", &cmd.parentID)
	singleStringFlag(flags, "intent-file", &cmd.intentFile)
	if cmd.name == "grant create" {
		singleStringFlag(flags, "account", &cmd.teamAccount)
		singleStringFlag(flags, "user", &cmd.resourceID)
		singleStringFlag(flags, "role", &role)
		singleStringFlag(flags, "app", &cmd.teamObserver.ApplicationID)
		singleStringFlag(flags, "env", &cmd.teamObserver.EnvironmentID)
	} else {
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			cmd.resourceID = strings.TrimPrefix(args[0], "grant/")
			args = args[1:]
		}
		singleStringFlag(flags, "confirm", &confirm)
	}
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return *cmd, err
	} else if err != nil || flags.NArg() != 0 || !profileName.MatchString(cmd.profile) || !ids.IsValid(cmd.parentID, "prj") ||
		(cmd.output != "table" && cmd.output != "wide" && cmd.output != "json") {
		return *cmd, bad
	}
	if cmd.name == "grant create" {
		if !ids.IsValid(cmd.teamAccount, "acc") || !ids.IsValid(cmd.resourceID, "usr") || !validTeamGrantRole(role) {
			return *cmd, bad
		}
		if role == grantRoleName(ioriclient.ProjectGrantObserverRole) {
			if !cmd.teamObserver.Valid() {
				return *cmd, bad
			}
		} else if cmd.teamObserver != (ioriclient.ProjectObserverTarget{}) {
			return *cmd, bad
		}
	} else if !ids.IsValid(cmd.resourceID, "acb") || confirm != cmd.resourceID {
		return *cmd, errors.New("inspect the binding with iori get grant/BINDING_ID --project PROJECT_ID. Confirm revocation with the same --confirm BINDING_ID")
	}
	return *cmd, nil
}

func validTeamGrantRole(role string) bool {
	return role == grantRoleName(ioriclient.ProjectGrantViewerRole) || role == grantRoleName(ioriclient.ProjectGrantObserverRole)
}

func runTeamGrant(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	catalog, err := openKanameCatalog(ctx, cmd.profile)
	if err != nil {
		return reportCatalogError(stderr, catalogLoginHint(cmd.profile, err))
	}
	defer catalog.kaname.CloseIdleConnections()
	client, subject := catalog.kaname, "user:"+catalog.userID
	create := cmd.name == "grant create"
	if create && cmd.resourceID == catalog.userID {
		fmt.Fprintln(stderr, "Choose a different user who has joined the selected account.")
		return 2
	}
	observer := cmd.teamObserver.Valid()
	inputs := []string{cmd.teamAccount, cmd.parentID, cmd.resourceID, ioriclient.ProjectGrantViewerRole}
	if observer {
		inputs[3] = ioriclient.ProjectGrantObserverRole
		inputs = append(inputs, cmd.teamObserver.ApplicationID, cmd.teamObserver.EnvironmentID)
	}
	intent, err := openTeamIntent(ctx, cmd, catalog, inputs...)
	if err != nil {
		return reportCatalogError(stderr, err)
	}
	ticket := ioriclient.KanameProjectGrantTicket{
		OperationID: intent.record.OperationID, BindingID: intent.record.ResourceID, ObserverRevocation: intent.record.ObserverRevocation,
	}
	if intent.fresh {
		switch {
		case observer:
			ticket, err = startTeamObserverGrant(ctx, catalog, subject, cmd)
		case create:
			ticket, err = client.StartTeamProjectGrant(ctx, subject, cmd.teamAccount, cmd.parentID, cmd.resourceID)
		default:
			ticket, err = client.StartTeamProjectGrantRevoke(ctx, subject, cmd.parentID, cmd.resourceID)
		}
		if err != nil {
			if !errors.Is(err, ioriclient.ErrAmbiguous) {
				code := ioriclient.ExitCode(err)
				if intent.recordOutcome(cmd.name, "", "", "", code) != nil {
					fmt.Fprintln(stderr, errTeamIntent)
				}
				fmt.Fprintln(stderr, catalogLoginHint(cmd.profile, err))
				return reportGrantStop(stderr, cmd, code)
			}
			return reportGrantStop(stderr, cmd, 0)
		}
		if intent.recordTeamOutcome(cmd.name, teamIntentRecord{
			OperationID: ticket.OperationID, ResourceID: ticket.BindingID, ObserverRevocation: ticket.ObserverRevocation,
		}) != nil {
			fmt.Fprintln(stderr, errTeamIntent)
			printGrantRecovery(stderr, cmd, ticket)
			return 10
		}
	} else if ticket.OperationID == "" {
		return reportGrantStop(stderr, cmd, intent.record.Exit)
	}
	if !create && ticket.BindingID != cmd.resourceID {
		return reportCatalogError(stderr, errTeamIntent)
	}
	// Publish the durable reference before polling, even when the
	// interactive user requested a JSON receipt.
	printGrantRecovery(stderr, cmd, ticket)
	err = waitKanameOperation(ctx, func(pollCtx context.Context) (bool, error) {
		if observer {
			return client.PollTeamProjectObserverGrant(pollCtx, subject, cmd.parentID, cmd.resourceID, cmd.teamObserver, ticket)
		}
		if create {
			return client.PollTeamProjectGrant(pollCtx, subject, cmd.parentID, cmd.resourceID, ticket)
		}
		return client.PollTeamProjectGrantRevoke(pollCtx, subject, cmd.parentID, ticket)
	})
	if err != nil {
		if errors.Is(err, ioriclient.ErrProjectGrantConflict) {
			fmt.Fprintf(stderr, "An exact grant already exists. Check iori get grants --project %s -o wide before issuing another grant.\n", cmd.parentID)
			return 6
		}
		return reportCatalogError(stderr, catalogLoginHint(cmd.profile, err))
	}
	// A completed receipt describes a past mutation. Read today's state,
	// including a possible later revocation, before reporting to the caller.
	details, err := readTeamGrant(ctx, client, subject, cmd.parentID, ticket.BindingID, create)
	if err != nil {
		return reportCatalogError(stderr, catalogLoginHint(cmd.profile, err))
	}
	if !matchesTeamGrant(cmd, subject, details, ticket) {
		fmt.Fprintln(stderr, "The current binding does not match the verified project grant.")
		return 1
	}
	if cmd.output == "json" {
		err = json.NewEncoder(stdout).Encode(struct {
			OperationID string                               `json:"operationId"`
			Grant       ioriclient.KanameProjectGrantDetails `json:"grant"`
		}{ticket.OperationID, details})
	} else {
		err = writeProjectGrant(stdout, cmd.output, details)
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

func startTeamObserverGrant(ctx context.Context, catalog *projectCatalog, subject string, cmd command) (ioriclient.KanameProjectGrantTicket, error) {
	primary, err := ioriclient.New(ioriclient.Config{
		Origin: catalog.primary.APIURL, CAFile: catalog.primary.CAFile, Credentials: catalog.primaryCredentials,
		RetryRateLimitedReads: true,
	})
	if err != nil {
		return ioriclient.KanameProjectGrantTicket{}, err
	}
	defer primary.CloseIdleConnections()
	return catalog.kaname.StartTeamProjectObserverGrant(ctx, primary, subject, cmd.teamAccount, cmd.parentID, cmd.resourceID, cmd.teamObserver)
}

func matchesTeamGrant(cmd command, subject string, details ioriclient.KanameProjectGrantDetails, ticket ioriclient.KanameProjectGrantTicket) bool {
	if cmd.name == "grant revoke" {
		return details.MatchesTeamProjectRevocation(ticket)
	}
	if details.SubjectType != "user" || details.SubjectID != cmd.resourceID {
		return false
	}
	if cmd.teamObserver.Valid() {
		return cmd.teamObserver.MatchesBinding(details, subject)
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
