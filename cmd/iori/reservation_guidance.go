// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

// The admin console enables these messages for a person using a terminal.
type reservationGuidanceKey struct{}

func reportReservationGuidance(ctx context.Context, stderr io.Writer, journal *cliintent.Journal, err error) {
	if enabled, _ := ctx.Value(reservationGuidanceKey{}).(bool); !enabled {
		return
	}
	record := journal.Record()
	if record.NativeRegistration == nil {
		return
	}

	fmt.Fprintln(stderr, "Iori accepted the reservation. Keep this console open until registration finishes. Reattaching starts a new session with a fresh workspace.")
	var failure *nativeRegistrationFailure
	errors.As(err, &failure)
	registrationDenied := failure != nil && ioriclient.ExitCode(err) == 4 &&
		(failure.stage == cliintent.NativeApplication || failure.stage == cliintent.NativeEnvironment)
	receipt := record.Receipt
	switch {
	case receipt == nil:
		fmt.Fprintln(stderr, "Resolve the reported intent file error before continuing.")
	case (err == nil || registrationDenied) && ids.IsValid(receipt.ReservationTarget.ProjectID, "prj"):
		fmt.Fprintln(stderr, "If you own or administer this Project, use your original login to request any missing grants for the reservation.")
		app := ""
		if record.Kind == cliintent.ReserveEnvironment {
			app = receipt.ReservationTarget.ApplicationID
		}
		fmt.Fprintln(stderr, " ", reservationGrantCommand(receipt.ReservationTarget.ProjectID, receipt.OperationID, app))
		fmt.Fprintln(stderr, "Wait for the required grants to become active before continuing.")
	case err != nil && (failure == nil || !failure.retry):
		fmt.Fprintln(stderr, "Resolve the reported error before continuing.")
	}

	path := journal.Path()
	if workspace := adminTunnelWorkspace(ctx); workspace != "" && filepath.Dir(path) == workspace {
		path = filepath.Base(path)
	}
	if strings.IndexFunc(path, unicode.IsSpace) >= 0 {
		path = "PATH"
	}
	fmt.Fprintf(stderr, "Use the original intent file with resume --intent-file %s\n", path)
	fmt.Fprintln(stderr, "If credentials expire, sign in again with the original user and the same primary and registration OAuth clients.")
}

func reservationGrantCommand(project, operation, app string) string {
	command := fmt.Sprintf("project grant --project %s --confirm %s --reservation %s", project, project, operation)
	if app != "" {
		command += " --app " + app
	}
	return command
}

func showReservationHelp(stdout io.Writer, command string) {
	fmt.Fprintln(stdout, "Sign in to the primary and registration portals as the same user. Save the reservation with --reserve-only and --intent-file NAME in this console.")
	if command == "app create" {
		fmt.Fprintln(stdout, "For a first App, a Project owner or administrator prepares the registration reader and controller with project grant --project PROJECT_ID --confirm PROJECT_ID.")
	}
	app := ""
	address := ".operation.response.application"
	if command == "env create" {
		app = "APP_ID"
		address = ".operation.response.environment"
	}
	fmt.Fprintf(stdout, "Use the reservation receipt's .operation.id and the projectId from %s.\n", address)
	if app != "" {
		fmt.Fprintln(stdout, "Use the applicationId from that same address for --app.")
	}
	fmt.Fprintln(stdout, "If you own or administer this Project, use your original login to request any missing grants for the reservation.")
	fmt.Fprintln(stdout, " ", reservationGrantCommand("PROJECT_ID", "RESERVATION_OPERATION_ID", app))
	fmt.Fprintln(stdout, "After the required grants are active, run resume --intent-file NAME in this same console session.")
}
