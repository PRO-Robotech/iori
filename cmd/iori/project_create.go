// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func parseProjectCreate(cmd *command, flags *commandFlags, args []string) (command, error) {
	for name, target := range map[string]*string{"account": &cmd.parentID, "name": &cmd.resourceID, "intent-file": &cmd.intentFile} {
		flags.Func(name, name, func(s string) error {
			if *target != "" || s == "" {
				return errors.New("expected a single nonempty value")
			}
			*target = s
			return nil
		})
	}
	if err := flags.parse(args); err != nil {
		return *cmd, err
	}
	if err := flags.validateOutput(cmd.output, "table", "name", "json"); err != nil {
		return *cmd, err
	}
	cmd.parentID = resourceArgument("account", cmd.parentID)
	if !profileName.MatchString(cmd.profile) || !ioriclient.ValidKanameProjectCreate(cmd.parentID, cmd.resourceID) {
		return *cmd, errors.New("use iori project create --account ACCOUNT_ID --name NAME [--intent-file PATH] [-o table|name|json]. Find the account with iori get accounts")
	}
	return *cmd, nil
}

func projectCreatePath(binding projectCreateJournalBinding, explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	// Stable selector for this exact command. The protected journal also
	// verifies the complete binding before returning an operation ID.
	root, err := ioriStateDir()
	if err != nil {
		return "", err
	}
	key, err := json.Marshal(binding)
	if err != nil {
		return "", errProjectCreateJournalInvalid
	}
	return filepath.Join(root, fmt.Sprintf("project-create-%x.json", sha256.Sum256(key))), nil
}

func reportProjectRejection(stderr io.Writer, account string, code int) {
	switch code {
	case 3:
		fmt.Fprintln(stderr, "Sign in to Iori again, then run iori auth login --registration with the same user.")
	case 4, 5:
		fmt.Fprintf(stderr, "Choose an available project with iori get projects --account %s or ask the account owner for access.\n", account)
	case 6:
		fmt.Fprintf(stderr, "Check iori get projects --account %s before choosing another name.\n", account)
	}
	fmt.Fprintln(stderr, "For a new request after a confirmed rejection, choose a new --intent-file.")
}

func runProjectCreate(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	catalog, err := openKanameCatalog(ctx, cmd.profile)
	if err != nil {
		return reportCatalogError(stderr, catalogLoginHint(cmd.profile, err))
	}
	defer catalog.kaname.CloseIdleConnections()
	subject := "user:" + catalog.userID
	api, err := ioriclient.NormalizeOrigin(catalog.primary.APIURL)
	if err != nil {
		fmt.Fprintln(stderr, "Invalid Iori API origin in this profile.")
		return 2
	}
	binding := projectCreateJournalBinding{
		APIOrigin: api, KanameIssuer: catalog.registrationOrigin, UserID: catalog.userID,
		Profile: cmd.profile, AccountID: cmd.parentID, ProjectName: cmd.resourceID,
	}
	path, err := projectCreatePath(binding, cmd.intentFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if workspace := adminTunnelWorkspace(ctx); workspace != "" && cmd.intentFile == "" {
		path = attachedProjectIntent(workspace, path)
	}
	if _, err := fmt.Fprintln(stderr, "Iori project creation intent", catalogCell(path)); err != nil {
		return 1
	}
	var journal *projectCreateJournal
	var fresh bool
	if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
		// Discovery is a preflight for new requests only. OperationService
		// checks the original actor independently of current membership.
		accounts, lookupErr := catalog.kaname.ListKanameAccounts(ctx, subject)
		if lookupErr != nil {
			return reportCatalogError(stderr, catalogLoginHint(cmd.profile, lookupErr))
		}
		if !slices.ContainsFunc(accounts, func(a ioriclient.KanameAccount) bool { return a.ID == cmd.parentID }) {
			fmt.Fprintln(stderr, "Account not found in your catalog. Use iori get accounts.")
			return 5
		}
		journal, fresh, err = openProjectCreateJournal(path, binding)
	} else {
		journal, err = resumeProjectCreateJournal(path, binding)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	defer journal.Close()
	if code := journal.LocalStop(); code != 0 {
		fmt.Fprintln(stderr, "The original request stopped before transmission. Choose a new --intent-file to try again.")
		return code
	}
	if code := journal.Rejection(); code != 0 {
		fmt.Fprintln(stderr, "The previous attempt failed before an operation was accepted.")
		reportProjectRejection(stderr, binding.AccountID, code)
		return code
	}
	operation, project := journal.Ticket()
	ticket := ioriclient.KanameProjectCreateTicket{
		AccountID: binding.AccountID, Name: binding.ProjectName, OperationID: operation, ProjectID: project,
		Status: ioriclient.KanameProjectCreatePending,
	}
	if fresh {
		ticket, err = catalog.kaname.StartKanameProjectCreate(ctx, subject, binding.AccountID, binding.ProjectName)
	}
	if ticket.OperationID != "" {
		statusCommand := "iori project status --operation " + ticket.OperationID
		envProfile := os.Getenv("IORI_PROFILE")
		if cmd.profile != "default" || (envProfile != "" && envProfile != cmd.profile) {
			statusCommand += " --profile " + cmd.profile
		}
		fmt.Fprintln(stderr, "Check the accepted Kaname operation with", statusCommand)
	}
	if fresh {
		if ticket.OperationID != "" {
			if saveErr := journal.SaveTicket(ticket.OperationID, ticket.ProjectID); saveErr != nil {
				fmt.Fprintf(stderr, "Cannot save Kaname operation %s for project %s. Preserve these IDs. Do not submit another create request.\n", ticket.OperationID, ticket.ProjectID)
				return 10
			}
		} else if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			code := ioriclient.ExitCode(err)
			fmt.Fprintln(stderr, "The request stopped before transmission. Choose a new --intent-file to try again.")
			if saveErr := journal.SaveLocalStop(code); saveErr != nil {
				fmt.Fprintln(stderr, "Cannot record this local interruption.")
			}
			return code
		} else if errors.Is(err, ioriclient.ErrKanameProjectCreateRejected) && !errors.Is(err, ioriclient.ErrAmbiguous) {
			code := ioriclient.ExitCode(err)
			fmt.Fprintln(stderr, err)
			reportProjectRejection(stderr, binding.AccountID, code)
			if saveErr := journal.SaveRejection(code); saveErr != nil {
				fmt.Fprintln(stderr, "Could not record the rejection. The original intent will not be submitted again.")
			}
			return code
		}
	}
	if ticket.OperationID == "" {
		fmt.Fprintf(stderr, "The project request has no verified operation ID. Its outcome is unknown. Check iori get projects --account %s before taking further action. This intent will not send another POST.\n", binding.AccountID)
		return 10
	}
	if err == nil && ticket.Status == ioriclient.KanameProjectCreatePending {
		err = waitKanameOperation(ctx, func(pollCtx context.Context) (bool, error) {
			var readErr error
			ticket, readErr = catalog.kaname.PollKanameProjectCreate(pollCtx, subject, ticket)
			return ticket.Status == ioriclient.KanameProjectCreateSucceeded, readErr
		})
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		if ticket.Status == ioriclient.KanameProjectCreateFailed {
			fmt.Fprintf(stderr, "Kaname operation %s failed.\n", ticket.OperationID)
			reportProjectRejection(stderr, binding.AccountID, ioriclient.ExitCode(err))
		} else {
			fmt.Fprintf(stderr, "Kaname operation %s is not confirmed as complete. Use the status command above to check it.\n", ticket.OperationID)
		}
		return ioriclient.ExitCode(err)
	}
	if ticket.Status != ioriclient.KanameProjectCreateSucceeded || ticket.Result == nil {
		fmt.Fprintln(stderr, "Missing Kaname project creation receipt. Use the status command above to check it.")
		return 10
	}
	if err := writeProjectCreateReceipt(stdout, cmd.output, ticket); err != nil {
		fmt.Fprintln(stderr, "Cannot write the project receipt. Use the status command above to check it.")
		return 1
	}
	return 0
}
