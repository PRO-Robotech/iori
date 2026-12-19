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
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func addTeamFlag(flags *flag.FlagSet, name string, dst *string) {
	flags.Func(name, name, func(s string) error {
		if *dst != "" || s == "" {
			return errors.New("expected one nonempty value")
		}
		*dst = s
		return nil
	})
}

func parseTeamCommand(cmd *command, flags *flag.FlagSet, args []string) (command, error) {
	switch cmd.name {
	case "member invite":
		addTeamFlag(flags, "account", &cmd.parentID)
		addTeamFlag(flags, "email", &cmd.resourceID)
		addTeamFlag(flags, "email-file", &cmd.valuesFile)
		addTeamFlag(flags, "intent-file", &cmd.intentFile)
	case "account create":
		addTeamFlag(flags, "name", &cmd.resourceID)
		addTeamFlag(flags, "intent-file", &cmd.intentFile)
	default:
		addTeamFlag(flags, "operation", &cmd.operationID)
	}
	bad := fmt.Errorf("invalid arguments. Use iori %s --help", cmd.name)
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return *cmd, err
	} else if err != nil || flags.NArg() != 0 || !profileName.MatchString(cmd.profile) || (cmd.output != "table" && cmd.output != "json") {
		return *cmd, bad
	}
	switch cmd.name {
	case "member invite":
		if !ids.IsValid(cmd.parentID, "acc") || (cmd.resourceID == "") == (cmd.valuesFile == "") ||
			(cmd.resourceID != "" && !ioriclient.ValidKanameMembershipInvite(cmd.parentID, cmd.resourceID)) {
			return *cmd, bad
		}
	case "account create":
		if !ioriclient.ValidKanameAccountCreate(cmd.resourceID) {
			return *cmd, errors.New("choose a DNS label for the team account. The personal-cloud- prefix is reserved")
		}
	default:
		if !ids.IsValid(cmd.operationID, "iop") {
			return *cmd, bad
		}
	}
	return *cmd, nil
}

// Keep Kaname operation status distinct from the subject's membership state.
// An invitation operation may succeed while the person still needs to sign in.
type teamReceipt struct {
	op, resource, related, status string
	result                        any
	table                         resourceTable
}

func accountReceipt(t ioriclient.KanameAccountCreateTicket) teamReceipt {
	table := resourceTable{kind: "account", header: []string{"NAME", "ACCOUNT ID", "DEFAULT PROJECT ID", "STATUS", "OPERATION ID"}}
	var account, project string
	if t.Result != nil {
		account, project = t.Result.AccountID, t.Result.DefaultProjectID
	}
	table.add(t.Name, account, project, string(t.Status), t.OperationID)
	return teamReceipt{op: t.OperationID, resource: t.AccountID, related: t.DefaultProjectID, status: string(t.Status), result: t, table: table}
}

func invitationReceipt(t ioriclient.KanameMembershipTicket) teamReceipt {
	table := resourceTable{kind: "member", header: []string{"ACCOUNT ID", "USER ID", "MEMBERSHIP ID", "STATE AT INVITE", "STATUS", "OPERATION ID"}}
	var user, membership, state string
	if t.Result != nil {
		user, membership, state = t.Result.UserID, t.Result.MembershipID, t.Result.State
	}
	table.add(t.AccountID, user, membership, state, string(t.Status), t.OperationID)
	return teamReceipt{op: t.OperationID, status: string(t.Status), result: t, table: table}
}

func runTeamCommand(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	if cmd.valuesFile != "" {
		raw, err := trustedfile.Read(cmd.valuesFile, 256, true)
		cmd.resourceID = strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
		if err != nil || !ioriclient.ValidKanameMembershipInvite(cmd.parentID, cmd.resourceID) {
			fmt.Fprintln(stderr, "Use a private file with one email address. In the admin console, enter it with put address.")
			return 2
		}
	}
	catalog, err := openKanameCatalog(ctx, cmd.profile)
	if err != nil {
		return reportCatalogError(stderr, catalogLoginHint(cmd.profile, err))
	}
	defer catalog.kaname.CloseIdleConnections()
	subject := "user:" + catalog.userID
	client := catalog.kaname
	var receipt teamReceipt
	switch cmd.name {
	case "account status":
		t, err := client.GetKanameAccountCreate(ctx, subject, cmd.operationID)
		return printTeamReceipt(ctx, cmd, accountReceipt(t), err, stdout, stderr)
	case "member status":
		t, err := client.GetKanameMembershipInvite(ctx, subject, cmd.operationID)
		return printTeamReceipt(ctx, cmd, invitationReceipt(t), err, stdout, stderr)
	}
	intent, err := openTeamIntent(ctx, cmd, catalog, cmd.parentID, cmd.resourceID)
	if err != nil {
		return reportCatalogError(stderr, err)
	}
	if !intent.fresh && intent.record.OperationID == "" {
		return reportTeamStop(stderr, intent.record.Exit, cmd.name)
	}
	if intent.fresh {
		if cmd.name == "member invite" {
			accounts, lookupErr := client.ListKanameAccounts(ctx, subject)
			if lookupErr != nil || !slices.ContainsFunc(accounts, func(a ioriclient.KanameAccount) bool { return a.ID == cmd.parentID }) {
				code := 5
				if lookupErr != nil {
					code = reportCatalogError(stderr, catalogLoginHint(cmd.profile, lookupErr))
				}
				if intent.recordOutcome(cmd.name, "", "", "", code) != nil {
					fmt.Fprintln(stderr, errTeamIntent)
				}
				fmt.Fprintln(stderr, "Invitation was not sent. Select an available account with iori get accounts and use a new --intent-file.")
				return code
			}
			t, startErr := client.StartKanameMembershipInvite(ctx, subject, cmd.parentID, cmd.resourceID)
			receipt, err = invitationReceipt(t), startErr
		} else {
			t, startErr := client.StartKanameAccountCreate(ctx, subject, cmd.resourceID)
			receipt, err = accountReceipt(t), startErr
		}
		if receipt.op == "" {
			if err != nil && !errors.Is(err, ioriclient.ErrAmbiguous) &&
				(errors.Is(err, ioriclient.ErrKanameMembershipInviteRejected) || errors.Is(err, ioriclient.ErrKanameAccountCreateRejected) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
				code := ioriclient.ExitCode(err)
				if intent.recordOutcome(cmd.name, "", "", "", code) != nil {
					fmt.Fprintln(stderr, errTeamIntent)
				}
				fmt.Fprintln(stderr, catalogLoginHint(cmd.profile, err))
				return reportTeamStop(stderr, code, cmd.name)
			}
			return reportTeamStop(stderr, 0, cmd.name)
		}
		if intent.recordOutcome(cmd.name, receipt.op, receipt.resource, receipt.related, 0) != nil {
			fmt.Fprintln(stderr, errTeamIntent)
			fmt.Fprintln(stderr, teamRecovery(cmd, receipt.op))
			return 10
		}
	} else {
		r := intent.record
		receipt = teamReceipt{op: r.OperationID, resource: r.ResourceID, related: r.RelatedID, status: "pending"}
	}
	if err == nil && receipt.status == "pending" {
		if cmd.output != "json" || adminTunnelWorkspace(ctx) == "" {
			fmt.Fprintln(stderr, teamRecovery(cmd, receipt.op))
		}
		err = waitKanameOperation(ctx, func(pollCtx context.Context) (bool, error) {
			var next teamReceipt
			var e error
			if cmd.name == "account create" {
				t, pollErr := client.PollKanameAccountCreate(pollCtx, subject, ioriclient.KanameAccountCreateTicket{
					OperationID: receipt.op, AccountID: receipt.resource, DefaultProjectID: receipt.related, Name: cmd.resourceID,
				})
				next, e = accountReceipt(t), pollErr
			} else {
				t, pollErr := client.PollKanameMembershipInvite(pollCtx, subject, ioriclient.KanameMembershipTicket{OperationID: receipt.op, AccountID: cmd.parentID})
				next, e = invitationReceipt(t), pollErr
			}
			if e == nil || next.status == "failed" {
				receipt = next
			}
			return receipt.status != "pending", e
		})
		if err != nil && receipt.status != "failed" {
			fmt.Fprintln(stderr, teamRecovery(cmd, receipt.op))
		}
	}
	return printTeamReceipt(ctx, cmd, receipt, err, stdout, stderr)
}

func teamRecovery(cmd command, op string) string {
	kind, _, _ := strings.Cut(cmd.name, " ")
	return fmt.Sprintf("Check the original operation with iori %s status --operation %s --profile %s", kind, op, cmd.profile)
}

func reportTeamStop(stderr io.Writer, code int, action string) int {
	if code == 0 {
		fmt.Fprintln(stderr, "The outcome is unknown. This intent will not submit the request again.")
		if action == "account create" {
			fmt.Fprintln(stderr, "Check iori get accounts before taking further action.")
		} else {
			fmt.Fprintln(stderr, "Check with the recipient before issuing a new invitation. A second invitation can send another email and extend the deadline.")
		}
		return 10
	}
	if code == 3 || code == 4 {
		fmt.Fprintln(stderr, "Check your sign-in and permissions. Invitations require account editor access and auth login --registration at ACR 2.")
	}
	if code == 6 && action == "account create" {
		fmt.Fprintln(stderr, "Check iori get accounts before choosing another name.")
	}
	fmt.Fprintln(stderr, "This request stopped. After resolving the cause, use a new --intent-file.")
	return code
}

func printTeamReceipt(ctx context.Context, cmd command, r teamReceipt, err error, stdout, stderr io.Writer) int {
	if err != nil && r.status != "failed" {
		return reportCatalogError(stderr, catalogLoginHint(cmd.profile, err))
	}
	var writeErr error
	if cmd.output == "json" {
		writeErr = json.NewEncoder(stdout).Encode(r.result)
	} else {
		writeErr = r.table.write(stdout, cmd.output)
	}
	if writeErr != nil {
		fmt.Fprintln(stderr, "Could not print the operation receipt.", teamRecovery(cmd, r.op))
		return 1
	}
	if err != nil && (cmd.output != "json" || adminTunnelWorkspace(ctx) == "") {
		fmt.Fprintln(stderr, err)
	}
	return ioriclient.ExitCode(err)
}
