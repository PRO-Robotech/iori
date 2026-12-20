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
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type databaseMigrationOptions struct {
	targetDigest string
	decisionID   string
}

func parseDatabaseMigration(args []string, profile string) (command, error) {
	cmd := command{name: "database migration"}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		return cmd, flag.ErrHelp
	}
	if args[0] != "migration" {
		return cmd, newCommandFlags(cmd.name).argumentError("unknown database command")
	}
	args = args[1:]
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		return cmd, flag.ErrHelp
	}
	switch args[0] {
	case "preview", "approve":
		cmd.name += " " + args[0]
	default:
		return cmd, newCommandFlags(cmd.name).argumentError("choose preview or approve")
	}
	flags := newCommandFlags(cmd.name)
	singleStringFlag(flags, "env", &cmd.envID)
	flags.StringVar(&cmd.profile, "profile", profile, "Iori profile")
	flags.StringVar(&cmd.output, "output", "table", "table or json")
	flags.StringVar(&cmd.output, "o", "table", "table or json")
	if cmd.name == "database migration approve" {
		singleStringFlag(flags, "target-digest", &cmd.databaseMigration.targetDigest)
		singleStringFlag(flags, "decision-id", &cmd.databaseMigration.decisionID)
	}
	if err := flags.parse(args[1:]); err != nil {
		return cmd, err
	}
	cmd.envID = resourceArgument("env", cmd.envID)
	if !validEnvironmentSelection(cmd.envID) {
		return cmd, flags.argumentError("select a Job environment with --env env/NAME or --env env/ID")
	}
	if cmd.name == "database migration approve" && !workloaddelivery.ValidMaterialDigest(cmd.databaseMigration.targetDigest) {
		return cmd, flags.argumentError("pass the exact --target-digest from database migration preview")
	}
	if cmd.databaseMigration.decisionID != "" && !jwsv1.ValidJTI(cmd.databaseMigration.decisionID) {
		return cmd, flags.argumentError("--decision-id must be a lowercase UUIDv4")
	}
	if !profileName.MatchString(cmd.profile) {
		return cmd, flags.argumentError("invalid Iori profile name")
	}
	return cmd, flags.validateOutput(cmd.output, "table", "json")
}

func runDatabaseMigration(ctx context.Context, session profileSession, cmd command, stdout, stderr io.Writer) int {
	if !strings.HasPrefix(session.actor.SubjectID, "user:") {
		fmt.Fprintln(stderr, "Database migration requires a human Iori session. Sign in with iori auth login.")
		return 4
	}
	ctx = context.WithValue(ctx, specMutationAccountKey{}, session.activeAccount)
	if cmd.name == "database migration approve" {
		return runDatabaseMigrationApproval(ctx, session.client, cmd, stdout, stderr)
	}
	result, meta, err := session.client.GetDatabaseMigration(ctx, cmd.envID)
	if err != nil {
		writeRequestError(stderr, meta, err)
		return ioriclient.ExitCode(err)
	}
	table := resourceTable{header: []string{"FIELD", "VALUE"}, rows: [][]string{
		{"JOB ENVIRONMENT", "env/" + result.EnvironmentID},
		{"COMPONENT", result.ComponentID},
		{"RUN KEY", result.RunKey},
		{"REVISION", result.Revision},
		{"SPEC DIGEST", result.SpecDigest},
		{"IMAGE DIGEST", result.ImageDigest},
		{"DATABASE ENVIRONMENT", "env/" + result.DatabaseEnvironmentID},
		{"DATABASE REQUEST", result.RequestID},
		{"DATABASE SOURCE", "database/" + result.SourceID},
		{"REGISTERED VERSION", result.RegisteredVersion},
		{"TARGET DIGEST", result.TargetDigest},
	}}
	return writeDatabaseMigrationResult(cmd.output, result, table, stdout, stderr)
}

func runDatabaseMigrationApproval(ctx context.Context, client *ioriclient.Client, cmd command, stdout, stderr io.Writer) int {
	if err := ctx.Err(); err != nil {
		writeRequestError(stderr, ioriclient.ResponseMeta{}, err)
		return ioriclient.ExitCode(err)
	}
	options := cmd.databaseMigration
	if options.decisionID == "" {
		decision, err := uuid.NewRandom()
		if err != nil {
			fmt.Fprintln(stderr, "Could not create a migration decision ID.")
			return 1
		}
		options.decisionID = decision.String()
	}
	// Print the exact target and replay ID before sending a request that may
	// commit without returning a usable response to the CLI.
	if _, err := fmt.Fprintf(stderr, "Migration decision ID %s for env/%s and target %s\n",
		options.decisionID, cmd.envID, options.targetDigest); err != nil {
		return 1
	}
	result, meta, err := client.ApproveDatabaseMigration(ctx, cmd.envID, options.targetDigest, options.decisionID)
	if err != nil {
		writeRequestError(stderr, meta, err)
		switch {
		case meta.HTTPStatus == http.StatusConflict || meta.HTTPStatus == http.StatusGone:
			fmt.Fprintf(stderr, "Run iori database migration preview --env env/%s to review the current target before a new decision.\n", cmd.envID)
		case errors.Is(err, ioriclient.ErrAmbiguous) || meta.HTTPStatus == http.StatusTooManyRequests:
			fmt.Fprintf(stderr, "For an exact retry use --env env/%s --target-digest %s --decision-id %s. The original expiry applies.\n",
				cmd.envID, options.targetDigest, options.decisionID)
		}
		return ioriclient.ExitCode(err)
	}
	table := resourceTable{header: []string{"FIELD", "VALUE"}, rows: [][]string{
		{"JOB ENVIRONMENT", "env/" + result.EnvironmentID},
		{"TARGET DIGEST", result.TargetDigest},
		{"DECISION ID", result.DecisionID},
		{"ISSUED AT", result.IssuedAt},
		{"EXPIRES AT", result.ExpiresAt},
	}}
	return writeDatabaseMigrationResult(cmd.output, result, table, stdout, stderr)
}

func writeDatabaseMigrationResult(format string, result any, table resourceTable, stdout, stderr io.Writer) int {
	var err error
	if format == "json" {
		err = json.NewEncoder(stdout).Encode(result)
	} else {
		err = table.write(stdout, format)
	}
	if err != nil {
		fmt.Fprintln(stderr, "cannot write the Iori response")
		return 1
	}
	return 0
}
