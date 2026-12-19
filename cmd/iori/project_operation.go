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

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func parseProjectStatus(cmd *command, flags *flag.FlagSet, args []string) (command, error) {
	flags.Func("operation", "Kaname project creation operation ID", func(value string) error {
		if cmd.operationID != "" || !ids.IsValid(value, "iop") {
			return errors.New("expected a single Kaname operation ID")
		}
		cmd.operationID = value
		return nil
	})
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return *cmd, err
	} else if err != nil || flags.NArg() != 0 || cmd.operationID == "" || !profileName.MatchString(cmd.profile) ||
		(cmd.output != "table" && cmd.output != "json") {
		return *cmd, errors.New("use iori project status --operation OPERATION_ID [--profile NAME] [-o table|json]")
	}
	return *cmd, nil
}

func runProjectStatus(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	catalog, err := openKanameCatalog(ctx, cmd.profile)
	if err != nil {
		return reportCatalogError(stderr, catalogLoginHint(cmd.profile, err))
	}
	defer catalog.kaname.CloseIdleConnections()

	ticket, err := catalog.kaname.GetKanameProjectCreate(ctx, "user:"+catalog.userID, cmd.operationID)
	if err != nil && ticket.Status != ioriclient.KanameProjectCreateFailed {
		return reportCatalogError(stderr, catalogLoginHint(cmd.profile, err))
	}
	if writeErr := writeProjectCreateReceipt(stdout, cmd.output, ticket); writeErr != nil {
		fmt.Fprintln(stderr, "Cannot write the project receipt.")
		return 1
	}
	// The tunnel combines both streams. Leave verified JSON receipts as
	// exactly one document, including terminal Kaname rejections.
	if err != nil && (cmd.output != "json" || adminTunnelWorkspace(ctx) == "") {
		fmt.Fprintln(stderr, err)
	}
	return ioriclient.ExitCode(err)
}

func writeProjectCreateReceipt(w io.Writer, output string, ticket ioriclient.KanameProjectCreateTicket) error {
	if output == "json" {
		return json.NewEncoder(w).Encode(ticket)
	}
	table := resourceTable{kind: "project", header: []string{"NAME", "ID", "ACCOUNT ID", "STATUS", "OPERATION ID"}}
	table.add(ticket.Name, ticket.ProjectID, ticket.AccountID, string(ticket.Status), ticket.OperationID)
	return table.write(w, output)
}
