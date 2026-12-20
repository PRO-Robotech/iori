// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

func parseEnvironmentDeletion(cmd *command, flags *commandFlags, args []string) (command, error) {
	var confirm, expected string
	singleStringFlag(flags, "app", &cmd.parentID)
	singleStringFlag(flags, "if-revision", &expected)
	singleStringFlag(flags, "confirm", &confirm)
	names, err := flags.parseArgs(args, true)
	if err != nil {
		return *cmd, err
	}
	if err := flags.validateOutput(cmd.output, "table", "name", "json"); err != nil {
		return *cmd, err
	}
	if !profileName.MatchString(cmd.profile) {
		return *cmd, flags.argumentError("invalid Iori profile name")
	}
	cmd.envID = positionalEnvironmentID(names)
	cmd.parentID = resourceArgument("app", cmd.parentID)
	if !jwsv1.ValidEnvironmentID(cmd.envID) || !jwsv1.ValidApplicationID(cmd.parentID) {
		return *cmd, flags.argumentError("specify one environment ID and its application ID")
	}
	if expected != "0" {
		return *cmd, flags.argumentError("deleting an unused environment reservation requires --if-revision 0")
	}
	if confirm != "env/"+cmd.envID {
		return *cmd, flags.argumentError("repeat the exact env/ID in --confirm")
	}
	return *cmd, nil
}

func runEnvironmentDeletion(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	session, code, err := profileClient(ctx, cmd.profile, boundReads)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return code
	}
	defer session.client.CloseIdleConnections()

	op, meta, err := session.client.DeleteEnvironment(ctx, cmd.parentID, cmd.envID, session.actor.SubjectID, uuid.NewString())
	if err != nil {
		writeRequestError(stderr, meta, err)
		var remote *ioriclient.APIError
		if errors.As(err, &remote) {
			switch remote.Reason {
			case "ENVIRONMENT_NOT_DRAFT":
				fmt.Fprintln(stderr, "Choose an unused, unconfirmed environment reserved separately from its application.")
			case "TARGET_NOT_FOUND":
				fmt.Fprintln(stderr, "Check the application and environment IDs and use the profile that reserved the environment.")
			case "FORBIDDEN_ACTION":
				fmt.Fprintln(stderr, "Check that your user can still reserve environments on this application.")
			}
		}
		if errors.Is(err, ioriclient.ErrAmbiguous) {
			fmt.Fprintln(stderr, "Repeat the same delete command with the same application and environment IDs to verify the outcome.")
		}
		return ioriclient.ExitCode(err)
	}
	switch cmd.output {
	case "json":
		err = writeOperation(stdout, cmd.output, op)
	case "name":
		_, err = fmt.Fprintf(stdout, "env/%s\n", cmd.envID)
	default:
		_, err = fmt.Fprintf(stdout, "env/%s deleted (operation %s)\n", cmd.envID, op.GetId())
	}
	if err != nil {
		fmt.Fprintln(stderr, "cannot write the Iori response")
		return 1
	}
	return 0
}
