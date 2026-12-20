// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/PRO-Robotech/iori/internal/cliwait"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const databaseReadyCondition = "condition=Ready"

func validDatabaseStatusSelector(id string, qualified bool) bool {
	return databaseidentity.ValidSourceID(id) || !qualified && databaseidentity.ValidRequestID(id)
}

func databaseStatusSelector(names []string) string {
	switch len(names) {
	case 1:
		kind, id, ok := strings.Cut(names[0], "/")
		if ok && getResourceKind(kind) == "database" && validDatabaseStatusSelector(id, true) {
			return id
		}
	case 2:
		if getResourceKind(names[0]) == "database" && validDatabaseStatusSelector(names[1], false) {
			return names[1]
		}
	}
	return ""
}

func parseDatabaseWait(args []string, profile string) (command, error) {
	cmd := command{name: "database wait"}
	flags := newCommandFlags("wait")
	var condition string
	singleStringFlag(flags, "env", &cmd.envID)
	singleStringFlag(flags, "for", &condition)
	flags.StringVar(&cmd.profile, "profile", profile, "Iori profile")
	flags.StringVar(&cmd.output, "output", "table", "table or json")
	flags.StringVar(&cmd.output, "o", "table", "table or json")
	flags.DurationVar(&cmd.timeout, "timeout", cliwait.DefaultTimeout, "wait timeout")

	names, err := flags.parseArgs(args, true)
	if err != nil {
		return cmd, err
	}
	cmd.resourceID = databaseStatusSelector(names)
	cmd.envID = resourceArgument("env", cmd.envID)
	if cmd.resourceID == "" || !jwsv1.ValidEnvironmentID(cmd.envID) {
		return cmd, flags.argumentError("wait requires one database request ID or database/SOURCE_ID and --env ENV_ID")
	}
	if condition != databaseReadyCondition {
		return cmd, flags.argumentError("wait requires --for=condition=Ready")
	}
	if cmd.timeout < 0 {
		return cmd, flags.argumentError("--timeout must be nonnegative")
	}
	if !profileName.MatchString(cmd.profile) {
		return cmd, flags.argumentError("invalid Iori profile name")
	}
	return cmd, flags.validateOutput(cmd.output, "table", "json")
}

func resolveDatabaseOrder(ctx context.Context, client *ioriclient.Client, cmd command, stderr io.Writer) (databaseOrderCatalogEntry, int64, int) {
	var empty databaseOrderCatalogEntry
	view, meta, err := client.GetEnvironment(ctx, cmd.envID)
	if ctx.Err() != nil {
		return empty, 0, databaseStatusContextExit(ctx, stderr)
	}
	if err != nil {
		writeRequestError(stderr, meta, err)
		return empty, 0, ioriclient.ExitCode(err)
	}
	selector := cmd.resourceID
	if databaseidentity.ValidSourceID(selector) {
		selector = "database/" + selector
	}
	order, err := selectedDatabaseOrder(view, cmd.envID, selector)
	if err != nil {
		fmt.Fprintln(stderr, err)
		if errors.Is(err, errDatabaseOrderNotFound) {
			return empty, 0, 5
		}
		return empty, 0, 1
	}
	return order, view.GetCurrent().GetRevision(), 0
}

func runDatabaseOrderStatus(ctx context.Context, client *ioriclient.Client, cmd command, stdout, stderr io.Writer) int {
	wait := cmd.name == "database wait"
	if wait && cmd.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cmd.timeout)
		defer cancel()
	}
	entry, initialRevision, code := resolveDatabaseOrder(ctx, client, cmd, stderr)
	if code != 0 {
		return code
	}
	var previousReason string
	for {
		started := time.Now()
		status, meta, err := client.GetDatabaseOrderStatus(ctx, cmd.envID, entry.RequestID, entry.SourceID)
		if ctx.Err() != nil {
			return databaseStatusContextExit(ctx, stderr)
		}
		retryDelay := cliwait.DefaultPollInterval
		if err != nil {
			var remote *ioriclient.APIError
			if !wait || cmd.timeout == 0 || !errors.As(err, &remote) || !remote.Retryable ||
				remote.NextAction != "retry_same_request" ||
				(meta.HTTPStatus != http.StatusTooManyRequests && meta.HTTPStatus != http.StatusServiceUnavailable) {
				writeRequestError(stderr, meta, err)
				return ioriclient.ExitCode(err)
			}
			retryDelay = max(retryDelay, meta.RetryAfter)
		} else {
			if status.Revision < initialRevision {
				fmt.Fprintln(stderr, "Iori returned an older database order status")
				return 1
			}
			initialRevision = status.Revision
			// Subtract the entire exchange from the owner's remaining freshness.
			if status.FreshUntil != nil && status.FreshUntil.Sub(status.EvaluatedAt) <= time.Since(started) {
				status.Reason = dborderstatus.OwnerObservationStale
				status.Phase, status.NextAction = dborderstatus.Condition(status.Reason)
				status.ObservedAt, status.FreshUntil = nil, nil
			}
			if !wait || cmd.timeout == 0 || status.Phase == dborderstatus.Ready || status.Phase == dborderstatus.Failed ||
				status.Reason == dborderstatus.OwnerStatusNotConfigured || status.Reason == dborderstatus.OwnerEvidenceInvalid {
				return finishDatabaseStatus(status, cmd.output, wait, stdout, stderr)
			}
			if status.Reason != previousReason {
				fmt.Fprintf(stderr, "%s (%s). %s\n", status.Phase, status.Reason, databaseStatusGuidance(status.NextAction))
				previousReason = status.Reason
			}
		}
		timer := time.NewTimer(retryDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return databaseStatusContextExit(ctx, stderr)
		case <-timer.C:
		}
	}
}

func databaseStatusContextExit(ctx context.Context, stderr io.Writer) int {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		fmt.Fprintln(stderr, "timed out waiting for PostgreSQL readiness. Run iori describe database for the current status.")
		return 9
	}
	fmt.Fprintln(stderr, "database status request canceled")
	return 130
}

func finishDatabaseStatus(status dborderstatus.Status, output string, wait bool, stdout, stderr io.Writer) int {
	if err := writeDatabaseStatus(stdout, output, status); err != nil {
		fmt.Fprintln(stderr, "cannot write the Iori response")
		return 1
	}
	if !wait || status.Phase == dborderstatus.Ready {
		return 0
	}
	fmt.Fprintln(stderr, "database readiness was not confirmed ("+status.Reason+").", databaseStatusGuidance(status.NextAction))
	switch {
	case status.Phase == dborderstatus.Failed:
		return 7
	case status.Reason == dborderstatus.OwnerStatusNotConfigured || status.Reason == dborderstatus.OwnerEvidenceInvalid:
		return 10
	default:
		return 9
	}
}

func databaseStatusGuidance(action string) string {
	switch action {
	case "ContactOperator":
		return "Share the environment ID, request ID, source ID and reason with the database operator."
	case "RetryStatus":
		return "Read the database status again."
	case "CheckAssignment":
		return "Ask the environment operator to check the controller assignment."
	case "Wait":
		return "Wait for the database owner to report PostgreSQL readiness."
	case "VerifyApplicationAccess":
		return "Verify access from the application using its own workload identity."
	default:
		return ""
	}
}

func writeDatabaseStatus(out io.Writer, output string, status dborderstatus.Status) error {
	if output == "json" {
		return json.NewEncoder(out).Encode(status)
	}
	writer := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintf(writer, "Environment:\t%s\nRequest:\t%s\nSource:\t%s\nClass:\t%s\nRevision:\t%d\n",
		status.EnvironmentID, status.RequestID, status.SourceID, status.Class, status.Revision)
	fmt.Fprintf(writer, "Phase:\t%s\nReason:\t%s\nEvaluated at:\t%s\n",
		status.Phase, status.Reason, status.EvaluatedAt.UTC().Format(time.RFC3339Nano))
	if status.ObservedAt != nil {
		fmt.Fprintf(writer, "Observed at:\t%s\nFresh until:\t%s\n",
			status.ObservedAt.UTC().Format(time.RFC3339Nano), status.FreshUntil.UTC().Format(time.RFC3339Nano))
	}
	fmt.Fprintf(writer, "Next action:\t%s\n", databaseStatusGuidance(status.NextAction))
	return writer.Flush()
}
