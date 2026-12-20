// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var errReservationWait = errors.New("Iori reservations do not wait for an application revision")

type nativeRegistrationDriver struct {
	pin                     cliintent.NativeRegistrationPin
	registerChild           func(context.Context, ioriclient.NativeRegistrationWrite, string) (time.Time, ioriclient.ResponseMeta, error)
	unavailable             error
	workloadIdentity        *workloadIdentityRegistration
	workloadIdentityErr     error
	registrationCredentials ioriclient.CredentialProvider
	withdrawEnvironment     func(context.Context, *ioriv1.EnvironmentDeletionPreparation, string) (string, ioriclient.ResponseMeta, error)
	recoveryProfile         *registrationRecoveryProfile
	verifyWorkloadIdentity  func(context.Context, ioriclient.NativeWorkloadEnrollment, string) error
}

type nativeRegistrationFailure struct {
	stage cliintent.NativeStage
	phase string
	retry bool
	cause error
}

func (e *nativeRegistrationFailure) Error() string { return e.cause.Error() }
func (e *nativeRegistrationFailure) Unwrap() error { return e.cause }

func reportNativeRegistrationFailure(stderr io.Writer, meta ioriclient.ResponseMeta, err error) {
	var failure *nativeRegistrationFailure
	if errors.As(err, &failure) {
		fmt.Fprintf(stderr, "Iori registration stage=%s phase=%s http=%d retry=%t\n",
			failure.stage, failure.phase, meta.HTTPStatus, failure.retry)
	}
}

func parseRegistrationCommand(cmd *command, flags *commandFlags, args []string) (command, error) {
	var input ioriclient.ReservationInput
	var plan bool
	if cmd.name == "app create" {
		flags.StringVar(&input.ProjectID, "project", "", "Kaname project ID")
		flags.StringVar(&input.InitialEnvironmentName, "env-name", "", "first environment name")
		flags.BoolVar(&plan, "plan", false, "preview registration in the selected project")
		singleStringFlag(flags, "confirm-grant", &cmd.firstApplyConfirmation)
		flags.DurationVar(&cmd.timeout, "timeout", 0, "application registration timeout")
	} else {
		flags.StringVar(&input.ApplicationID, "app", "", "Iori application ID")
	}
	flags.StringVar(&input.Name, "name", "", "resource name")
	flags.StringVar(&cmd.intentFile, "intent-file", "", "reservation recovery file")
	flags.BoolVar(&cmd.reserveOnly, "reserve-only", false, "return the reserved IDs before registering with Kaname")
	if err := flags.parse(args); err != nil {
		return *cmd, err
	}
	if cmd.name == "app create" && (flagWasSet(flags, "plan") || flagWasSet(flags, "confirm-grant") || flagWasSet(flags, "timeout")) {
		return parseAppOnboarding(*cmd, flags, input, plan)
	}
	if err := flags.validateOutput(cmd.output, "json"); err != nil {
		return *cmd, err
	}
	var emptyIntentFlag bool
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "intent-file" && cmd.intentFile == "" {
			emptyIntentFlag = true
		}
	})
	if emptyIntentFlag {
		return *cmd, errors.New("an explicit Iori intent file flag requires a path")
	}
	input.ProjectID = resourceArgument("project", input.ProjectID)
	input.ApplicationID = resourceArgument("app", input.ApplicationID)
	write, err := ioriclient.PrepareReservation(input)
	cmd.reservation = write
	return *cmd, err
}

func reserve(ctx context.Context, session profileSession, cmd command, stderr io.Writer) (mutationResult, error) {
	result, _, err := reserveWithRecord(ctx, session, cmd, stderr)
	return result, err
}

func reserveWithRecord(ctx context.Context, session profileSession, cmd command, stderr io.Writer) (mutationResult, cliintent.Record, error) {
	if driver := session.nativeRegistration; driver != nil {
		if driver.unavailable != nil {
			return mutationResult{}, cliintent.Record{}, driver.unavailable
		}
		if cmd.name == "app create" && driver.workloadIdentityErr != nil {
			return mutationResult{}, cliintent.Record{}, driver.workloadIdentityErr
		}
	}
	write := cmd.reservation
	if driver := session.nativeRegistration; driver != nil && driver.recoveryProfile != nil {
		input := write.Input()
		input.RecoveryProfile = driver.recoveryDigest(input.ProjectID != "")
		var err error
		write, err = ioriclient.PrepareReservation(input)
		if err != nil {
			return mutationResult{}, cliintent.Record{}, err
		}
	}
	journal, err := cliintent.CreateReservation(ctx, cmd.intentFile, session.client.Origin(), session.actor, write)
	if err != nil {
		return mutationResult{}, cliintent.Record{}, err
	}
	defer journal.Close()
	if err := bindNativeRegistration(session.nativeRegistration, journal); err != nil {
		return mutationResult{}, journal.Record(), err
	}
	result, err := applyReservation(ctx, session, journal, write, stderr)
	if cmd.reserveOnly {
		if result.operation != nil {
			reportReservationGuidance(ctx, stderr, journal, err)
		}
		return result, journal.Record(), err
	}
	result, err = completeReservation(ctx, session, journal, result, err, stderr)
	return result, journal.Record(), err
}

func applyReservation(ctx context.Context, session profileSession, journal *cliintent.Journal,
	write ioriclient.ReservationWrite, stderr io.Writer,
) (mutationResult, error) {
	if _, err := fmt.Fprintln(stderr, "Iori intent file", journal.Path()); err != nil {
		return mutationResult{}, errors.New("cannot report the Iori intent path")
	}
	op, meta, err := session.client.Reserve(ctx, write, journal.Record().IdempotencyKey)
	if err != nil {
		observeFailedAttempt(journal, meta, err, stderr)
		return mutationResult{meta: meta}, err
	}
	address, err := write.DecodeReceipt(op, session.actor.SubjectID)
	if err != nil {
		observeFailedAttempt(journal, meta, ioriclient.ErrAmbiguous, stderr)
		return mutationResult{meta: meta}, ioriclient.ErrAmbiguous
	}
	receipt := cliintent.Receipt{OperationID: op.GetId(), RequestID: meta.RequestID, ReservationTarget: cliintent.TargetFrom(address)}
	result := mutationResult{operation: op, meta: meta, reservation: &receipt}
	if write.Input().RecoveryProfile != "" {
		fmt.Fprintln(stderr, "Iori reservation operation", op.GetId())
	}
	return result, journal.SaveReceipt(receipt)
}

func resumeReservation(ctx context.Context, session profileSession, journal *cliintent.Journal,
	record cliintent.Record, stderr io.Writer,
) (mutationResult, error) {
	if err := bindNativeRegistration(session.nativeRegistration, journal); err != nil {
		return mutationResult{}, err
	}
	result, err := recoverReservation(ctx, session, journal, record, stderr)
	return completeReservation(ctx, session, journal, result, err, stderr)
}

func completeReservation(ctx context.Context, session profileSession, journal *cliintent.Journal,
	result mutationResult, err error, stderr io.Writer,
) (mutationResult, error) {
	accepted := result.operation != nil
	reservation := result.reservation
	before := journal.Record().NativeRegistration
	result, err = finishReservation(ctx, session, journal, result, err)
	result.reservation = reservation
	reportNativeRegistrationFailure(stderr, result.meta, err)
	if accepted && err != nil {
		reportReservationGuidance(ctx, stderr, journal, err)
	} else if err == nil && before != nil && before.Environment.OperationID == "" {
		reportFirstAssignment(ctx, stderr, journal.Record())
	}
	return result, err
}

func recoverReservation(ctx context.Context, session profileSession, journal *cliintent.Journal,
	record cliintent.Record, stderr io.Writer,
) (mutationResult, error) {
	write, err := record.ReservationRequest()
	if err != nil {
		return mutationResult{}, err
	}
	if record.Receipt != nil {
		op, meta, err := session.client.GetOperation(ctx, record.Receipt.OperationID)
		if err != nil {
			return mutationResult{meta: meta}, err
		}
		address, err := write.DecodeReceipt(op, session.actor.SubjectID)
		if err != nil || cliintent.TargetFrom(address) != record.Receipt.ReservationTarget {
			return mutationResult{meta: meta}, errors.New("Iori operation address differs from the saved reservation")
		}
		return mutationResult{operation: op, meta: meta}, nil
	}
	if record.Attempt != nil && record.Attempt.Conflict != "" {
		return mutationResult{meta: ioriclient.ResponseMeta{RequestID: record.Attempt.RequestID}},
			fmt.Errorf("%w (%s)", errSavedConflict, record.Attempt.Conflict)
	}
	return applyReservation(ctx, session, journal, write, stderr)
}

func bindNativeRegistration(driver *nativeRegistrationDriver, journal *cliintent.Journal) error {
	if driver == nil {
		if journal.Record().NativeRegistration != nil {
			return fmt.Errorf("%w: this Iori intent requires its Kaname registration profile", cliintent.ErrIdentityMismatch)
		}
		return nil
	}
	if driver.unavailable != nil {
		return driver.unavailable
	}
	if driver.registerChild == nil {
		return cliintent.ErrInvalidRecord
	}
	record := journal.Record()
	application := record.Kind == cliintent.ReserveApplication
	if application && driver.workloadIdentityErr != nil {
		return driver.workloadIdentityErr
	}
	if record.Reservation != nil && record.Reservation.RecoveryProfile != "" &&
		(driver.recoveryProfile == nil || record.Reservation.RecoveryProfile != driver.recoveryDigest(application)) {
		return cliintent.ErrIdentityMismatch
	}
	return journal.PinNativeRegistration(driver.registrationPin(application))
}

func finishReservation(ctx context.Context, session profileSession, journal *cliintent.Journal,
	result mutationResult, err error,
) (mutationResult, error) {
	if session.nativeRegistration == nil {
		return result, err
	}
	if err != nil {
		return mutationResult{meta: result.meta}, err
	}
	record := journal.Record()
	if record.Receipt == nil || record.NativeRegistration == nil {
		return mutationResult{}, cliintent.ErrInvalidRecord
	}
	if record.Reservation.RecoveryProfile != "" {
		ctx = context.WithValue(ctx, registrationAccountKey{}, record.Receipt.ReservationTarget.AccountID)
	}
	if record.Kind == cliintent.ReserveApplication && record.NativeRegistration.Application.OperationID == "" {
		result, err := confirmNativeStage(ctx, session, journal, cliintent.NativeApplication)
		if err != nil {
			return result, err
		}
	}
	if record.Recovered && record.NativeRegistration.Environment.OperationID != "" {
		result, err = readRecoveredEnvironment(ctx, session, record)
	} else {
		// A local intent repeats the exact final confirmation to recheck access
		// and the live Kaname registration.
		result, err = confirmNativeStage(ctx, session, journal, cliintent.NativeEnvironment)
	}
	if err != nil || record.Kind != cliintent.ReserveApplication || session.nativeRegistration.workloadIdentity == nil {
		return result, err
	}
	if record.Reservation.RecoveryProfile != "" {
		done, meta, err := registrationWorkloadClaim(ctx, session, journal)
		if err != nil {
			return mutationResult{meta: meta}, &nativeRegistrationFailure{stage: "workload", phase: "recover", cause: err}
		}
		if done {
			return result, nil
		}
	}
	if meta, err := session.nativeRegistration.workloadIdentity.register(ctx, journal, session.actor.SubjectID); err != nil {
		// The environment receipt is durable, but the compound operation is
		// incomplete. Never print that receipt alongside the workload error.
		return mutationResult{meta: meta}, &nativeRegistrationFailure{
			stage: "workload", phase: "federate-" + mutationResponsePhase(meta), cause: err,
		}
	}
	if meta, err := enrollWorkloadIdentity(ctx, journal, session.client, session.nativeRegistration.registrationCredentials); err != nil {
		// The journal already pins the Kaname issuance, federation profile
		// and a separate idempotency key for Iori enrollment.
		return mutationResult{meta: meta}, &nativeRegistrationFailure{
			stage: "workload", phase: "enroll-" + mutationResponsePhase(meta),
			retry: meta.RetryAfter == 0 && retryVaultExchange(meta, err), cause: err,
		}
	}
	if record.Recovered {
		if err := verifyRecoveredWorkloadEnrollment(ctx, session, record.Receipt.ReservationTarget.Address()); err != nil {
			return mutationResult{}, &nativeRegistrationFailure{stage: "workload", phase: "verify", cause: err}
		}
	}
	return result, nil
}

func confirmNativeStage(ctx context.Context, session profileSession, journal *cliintent.Journal,
	stage cliintent.NativeStage,
) (mutationResult, error) {
	record := journal.Record()
	application := stage == cliintent.NativeApplication
	write, err := ioriclient.PrepareNativeRegistration(record.Receipt.ReservationTarget.Address(), application)
	if err != nil {
		return mutationResult{}, err
	}
	progress := record.NativeRegistration.Environment
	if application {
		progress = record.NativeRegistration.Application
	}
	version, saved := registrationversion.Parse(progress.Version)
	if !saved {
		var meta ioriclient.ResponseMeta
		version, meta, err = session.nativeRegistration.registerChild(ctx, write, session.actor.SubjectID)
		if err != nil {
			return mutationResult{meta: meta}, &nativeRegistrationFailure{
				stage: stage, phase: "register-" + mutationResponsePhase(meta),
				retry: retryChildRegistration(meta, err), cause: err,
			}
		}
		if err := journal.SaveNativeRegistrationVersion(stage, version); err != nil {
			return mutationResult{meta: meta}, &nativeRegistrationFailure{
				stage: stage, phase: "register-journal", cause: err,
			}
		}
	}
	key, err := journal.Record().NativeRegistrationKey(stage)
	if err != nil {
		return mutationResult{}, err
	}
	op, meta, err := session.client.ConfirmRegistration(ctx, write, version, key, session.actor.SubjectID)
	if err != nil {
		// An explicit resume can replay this exact confirmation using the saved
		// version and key. Each invocation sends the confirmation once.
		return mutationResult{meta: meta}, &nativeRegistrationFailure{
			stage: stage, phase: "confirm-" + mutationResponsePhase(meta),
			retry: meta.RetryAfter == 0 && retryVaultExchange(meta, err), cause: err,
		}
	}
	if err := journal.SaveNativeRegistrationConfirmation(stage, op.GetId(), meta.RequestID); err != nil {
		return mutationResult{meta: meta}, &nativeRegistrationFailure{
			stage: stage, phase: "confirm-journal", cause: err,
		}
	}
	return mutationResult{operation: op, meta: meta}, nil
}

// Kaname returns the original version on an authorized replay of the same
// reserved child. Only an explicit resume may resend those exact coordinates.
// A complete but invalid success response is not a transport interruption.
func retryChildRegistration(meta ioriclient.ResponseMeta, err error) bool {
	if meta.RetryAfter != 0 || ioriclient.ExitCode(err) != 10 {
		return false
	}
	switch meta.HTTPStatus {
	case 0:
		return meta.Failure == ioriclient.ResponseTransportFailure
	case http.StatusOK:
		return meta.Failure == ioriclient.ResponseBodyFailure
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return meta.Failure == "" && errors.Is(err, ioriclient.ErrAmbiguous)
	default:
		return false
	}
}
