// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/cliintent"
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
	revision, err := strconv.ParseInt(expected, 10, 64)
	if err != nil || revision < 0 || strconv.FormatInt(revision, 10) != expected {
		return *cmd, flags.argumentError("provide a nonnegative --if-revision")
	}
	cmd.baseRevision = revision
	if confirm != "env/"+cmd.envID {
		return *cmd, flags.argumentError("repeat the exact env/ID in --confirm")
	}
	return *cmd, nil
}

func runEnvironmentDeletion(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	mode := boundReads
	if cmd.baseRevision > 0 {
		mode = boundWithRegistration
	}
	session, code, err := profileClient(ctx, cmd.profile, mode)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return code
	}
	defer session.client.CloseIdleConnections()

	var op *operation.Operation
	var meta ioriclient.ResponseMeta
	if cmd.baseRevision == 0 {
		op, meta, err = session.client.DeleteEnvironment(ctx, cmd.parentID, cmd.envID, session.actor.SubjectID, uuid.NewString())
	} else {
		op, meta, err = deleteStoppedEnvironment(ctx, cmd, session)
	}
	if err != nil {
		writeRequestError(stderr, meta, err)
		var remote *ioriclient.APIError
		if errors.As(err, &remote) {
			switch remote.Reason {
			case "ENVIRONMENT_NOT_DRAFT":
				fmt.Fprintln(stderr, "Choose an unused, unconfirmed environment reserved separately from its application.")
			case "ENVIRONMENT_SUSPEND_REQUIRED":
				fmt.Fprintln(stderr, "Stop the exact current revision, wait for suspended, and retry with the stopped revision number.")
			case "ENVIRONMENT_HAS_DEPENDENCIES":
				fmt.Fprintln(stderr, "Keep this environment and its data. Only a separately created worker environment with no dependencies can be removed.")
				fmt.Fprintf(stderr, "Review the current state with describe env/%s. Stopping this workload cannot clear the restriction.\n", cmd.envID)
			case "ENVIRONMENT_WITHDRAWAL_REQUIRED":
				fmt.Fprintln(stderr, "Repeat the same delete command to resume the pending withdrawal.")
			case "TARGET_NOT_FOUND":
				fmt.Fprintln(stderr, "Check the application and environment IDs and use the profile that reserved the environment.")
			case "FORBIDDEN_ACTION":
				fmt.Fprintln(stderr, "Check that your user can still reserve environments on this application.")
			}
		}
		if errors.Is(err, ioriclient.ErrAmbiguous) {
			fmt.Fprintln(stderr, "Repeat the same delete command with the same application and environment IDs to verify the outcome.")
		}
		return mutationExitCode(err)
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

func deleteStoppedEnvironment(ctx context.Context, cmd command, session profileSession) (*operation.Operation, ioriclient.ResponseMeta, error) {
	native := session.nativeRegistration
	if native == nil || native.registrationCredentials == nil || native.withdrawEnvironment == nil {
		return nil, ioriclient.ResponseMeta{}, stoppedDeletionLoginError()
	}
	ctx = context.WithValue(ctx, registrationAccountKey{}, session.activeAccount)
	credential, err := native.registrationCredentials(ctx)
	if ctx.Err() != nil {
		return nil, ioriclient.ResponseMeta{}, ctx.Err()
	}
	if err != nil || credential.SubjectID != session.actor.SubjectID || credential.ClientID != native.pin.ClientID {
		return nil, ioriclient.ResponseMeta{}, stoppedDeletionLoginError()
	}
	subject, key := session.actor.SubjectID, uuid.NewString()
	prepared, meta, err := session.client.PrepareEnvironmentDeletion(ctx, cmd.parentID, cmd.envID, subject, key, cmd.baseRevision)
	if err != nil {
		return nil, meta, err
	}
	ctx = context.WithValue(ctx, registrationAccountKey{}, prepared.GetEnvironment().GetAccountId())
	receipt := ""
	if !prepared.GetCompleted() {
		receipt, meta, err = native.withdrawEnvironment(ctx, prepared, subject)
		if err != nil {
			return nil, meta, fmt.Errorf("withdrawal is pending for operation %s: %w", prepared.GetOperationId(), err)
		}
	}
	return session.client.CompleteEnvironmentDeletion(ctx, prepared, subject, key, receipt)
}

func stoppedDeletionLoginError() error {
	return fmt.Errorf("%w: use auth login --acr 2 and auth login --registration --acr 2 as the original user", cliintent.ErrIdentityMismatch)
}
