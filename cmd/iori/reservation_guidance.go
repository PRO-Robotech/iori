// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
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

	fmt.Fprintln(stderr, "Iori accepted the reservation. Save its operation ID. Reattaching starts a new session with a fresh workspace.")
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
	case failure != nil && failure.stage == "workload" && failure.phase == "recover":
		fmt.Fprintln(stderr, "Iori could not confirm the workload identity or permission to continue. Check both sign-ins and the active account with auth status.")
		fmt.Fprintln(stderr, "Keep this reservation. A missing Kaname receipt does not authorize a second identity.")
	case err != nil && (failure == nil || !failure.retry):
		fmt.Fprintln(stderr, "Resolve the reported error before continuing.")
	}

	fmt.Fprintf(stderr, "In this session, use resume --intent-file %s\n", guidanceFile(ctx, journal.Path()))
	fmt.Fprintln(stderr, "If credentials expire, sign in again with the original user and the same primary and registration OAuth clients.")
	if receipt != nil && ids.IsValid(receipt.OperationID, "ior") {
		if failure != nil && failure.stage == "workload" {
			fmt.Fprintln(stderr, "After reconnecting, run these commands as the original user.")
			fmt.Fprintln(stderr, "  auth login --acr 2")
			fmt.Fprintln(stderr, "  auth login --registration --acr 2")
			fmt.Fprintf(stderr, "  resume --operation %s\n", receipt.OperationID)
		} else {
			fmt.Fprintf(stderr, "After reconnecting, use resume --operation %s\n", receipt.OperationID)
		}
	}
}

func revisionRecoveryInteractive(ctx context.Context, stderr io.Writer) bool {
	if interactive, specified := ctx.Value(reservationGuidanceKey{}).(bool); specified {
		return interactive
	}
	if file, ok := stderr.(*os.File); ok {
		info, err := file.Stat()
		return err == nil && info.Mode()&os.ModeCharDevice != 0
	}
	return false
}

type revisionRecoveryProfileKey struct{}

func withRevisionRecoveryProfile(ctx context.Context, cmd command) context.Context {
	if cmd.inConsole {
		return ctx
	}
	return context.WithValue(ctx, revisionRecoveryProfileKey{}, cmd.profile)
}

func revisionRecoveryCommand(ctx context.Context, args string) string {
	profile, _ := ctx.Value(revisionRecoveryProfileKey{}).(string)
	if profile == "" {
		return args
	}
	return "iori " + args + " --profile " + profile
}

func reportRevisionCandidateGuidance(ctx context.Context, stderr io.Writer, operationID string) error {
	if !revisionRecoveryInteractive(ctx, stderr) || !ids.IsValid(operationID, "ior") {
		return nil
	}
	if _, err := fmt.Fprintf(stderr, "Iori is about to send the write. Save this operation ID to check the outcome after reconnecting with the same sign-in and active account.\n"+
		"  %s\n"+
		"A missing operation leaves the outcome unknown while the request may still be running.\n",
		revisionRecoveryCommand(ctx, "operation get --id "+operationID)); err != nil {
		return errors.New("cannot report the Iori operation ID before sending the write")
	}
	return nil
}

// The caller has verified the server receipt.
func reportRevisionReceiptGuidance(ctx context.Context, stderr io.Writer, operationID, environmentID string, revision int64) {
	if !revisionRecoveryInteractive(ctx, stderr) || !reportSavedRevision(stderr, operationID, environmentID, revision) {
		return
	}
	fmt.Fprintf(stderr, "If the connection is interrupted, use the original sign-in and active account to run these commands.\n"+
		"  %s\n  %s\n", revisionRecoveryCommand(ctx, "operation get --id "+operationID),
		revisionRecoveryCommand(ctx, fmt.Sprintf("status --env %s --revision %d", environmentID, revision)))
}

func reportSavedRevision(stderr io.Writer, operationID, environmentID string, revision int64) bool {
	if !ids.IsValid(operationID, "ior") || !jwsv1.ValidEnvironmentID(environmentID) || revision <= 0 {
		return false
	}
	_, err := fmt.Fprintf(stderr, "Iori accepted operation %s for environment %s at revision %d.\n", operationID, environmentID, revision)
	return err == nil
}

// A repeated confirmation is not evidence that the environment still
// needs assignment. Only suggest the initial, generation-checked request.
func reportFirstAssignment(ctx context.Context, out io.Writer, record cliintent.Record) {
	interactive, _ := ctx.Value(reservationGuidanceKey{}).(bool)
	if !interactive || record.Receipt == nil || record.NativeRegistration == nil ||
		!ids.IsValid(record.NativeRegistration.Environment.OperationID, "ior") {
		return
	}
	if record.Kind == cliintent.ReserveApplication {
		if !ids.IsValid(record.NativeRegistration.WorkloadIdentity.EnrollmentOperationID, "ior") {
			return
		}
	} else if record.Kind != cliintent.ReserveEnvironment {
		return
	}
	env := record.Receipt.ReservationTarget.EnvironmentID
	controller := os.Getenv("IORI_ADMIN_CONTROLLER_ID")
	if !jwsv1.ValidEnvironmentID(env) || !ids.IsValid(controller, "sva") {
		return
	}
	fmt.Fprintf(out, "Check the current assignment with get assignment --env %s\n", env)
	fmt.Fprintln(out, "For a single ordinary Job in schema 1, save revision 1 and verify its receipt before assigning the controller.")
	fmt.Fprintln(out, "For a migration Job, save the declaration first and obtain database migration approval after assignment.")
	fmt.Fprintf(out, "  env assign --env %s --controller %s --expected-generation 0 --expected-spec-revision 1\n", env, controller)
	fmt.Fprintln(out, "For web or worker, assign the controller while the environment is empty.")
	fmt.Fprintf(out, "  env assign --env %s --controller %s --expected-generation 0\n", env, controller)
	app := record.Receipt.ReservationTarget.ApplicationID
	if record.Kind == cliintent.ReserveApplication && jwsv1.ValidApplicationID(app) {
		fmt.Fprintf(out, "Import an approved digest-pinned image with image import --app app/%s --source SOURCE_IMAGE.\n", app)
		fmt.Fprintf(out, "For web or worker, put the returned image in FILE and run apply env/%s -f FILE --if-empty --wait after assignment.\n", env)
	}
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
	fmt.Fprintln(stdout, "Before reserving, sign in as the Project owner or administrator who will complete the grants. Another user cannot use your reservation receipt.")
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
	fmt.Fprintln(stdout, "After reconnecting, sign in with the same user and OAuth clients. Run resume --operation RESERVATION_OPERATION_ID.")
}
