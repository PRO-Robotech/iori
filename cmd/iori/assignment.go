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
	"strconv"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

var errAssignmentWait = errors.New("Iori assignment recovery returns the request receipt")

func parseAssignmentCommand(cmd *command, flags *flag.FlagSet, args []string) (command, error) {
	var input ioriclient.AssignmentInput
	var generation string
	flags.StringVar(&input.EnvironmentID, "env", "", "Iori environment ID")
	flags.StringVar(&input.ControllerSubjectID, "controller", "", "Kaname controller ServiceAccount ID")
	flags.StringVar(&generation, "expected-generation", "", "current assignment generation, 0 for the first assignment")
	flags.StringVar(&cmd.intentFile, "intent-file", "", "assignment recovery file")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return *cmd, err
	} else if err != nil || flags.NArg() != 0 || cmd.output != "json" {
		return *cmd, errors.New("invalid arguments for the Iori assignment")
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
	expected, err := strconv.ParseInt(generation, 10, 64)
	if err != nil || strconv.FormatInt(expected, 10) != generation {
		return *cmd, errors.New("provide the expected Iori assignment generation")
	}
	input.ExpectedGeneration = expected
	cmd.assignment, err = ioriclient.PrepareAssignment(input)
	return *cmd, err
}

func assign(ctx context.Context, session profileSession, cmd command, stderr io.Writer) (mutationResult, error) {
	journal, err := cliintent.CreateAssignment(ctx, cmd.intentFile, session.client.Origin(), session.actor, cmd.assignment)
	if err != nil {
		return mutationResult{}, err
	}
	defer journal.Close()
	return applyAssignment(ctx, session, journal, cmd.assignment, stderr)
}

func applyAssignment(ctx context.Context, session profileSession, journal *cliintent.Journal,
	write ioriclient.AssignmentWrite, stderr io.Writer,
) (mutationResult, error) {
	if _, err := fmt.Fprintln(stderr, "Iori intent file", journal.Path()); err != nil {
		return mutationResult{}, errors.New("cannot report the Iori intent path")
	}
	op, meta, err := session.client.AssignController(ctx, write, journal.Record().IdempotencyKey)
	if err != nil {
		observeFailedAttempt(journal, meta, err, stderr)
		reportAssignmentResponse(stderr, meta, err)
		return mutationResult{meta: meta}, err
	}
	receipt, err := write.DecodeReceipt(op, session.actor.SubjectID)
	if err != nil {
		observeFailedAttempt(journal, meta, ioriclient.ErrAmbiguous, stderr)
		fmt.Fprintf(stderr, "Iori assignment response http=%d phase=receipt retry=false\n", meta.HTTPStatus)
		return mutationResult{meta: meta}, ioriclient.ErrAmbiguous
	}
	if err := journal.SaveReceipt(cliintent.Receipt{
		OperationID: op.GetId(), RequestID: meta.RequestID,
		Assignment: &cliintent.AssignmentReceipt{Target: cliintent.TargetFrom(receipt.GetAddress()), Generation: receipt.GetGeneration()},
	}); err != nil {
		fmt.Fprintf(stderr, "Iori assignment response http=%d phase=journal retry=false\n", meta.HTTPStatus)
		return mutationResult{meta: meta}, err
	}
	return mutationResult{operation: op, meta: meta}, nil
}

// Only an exchange interrupted in transit or a dependency/gateway error can
// be retried automatically. A complete invalid success response stays a failure.
func reportAssignmentResponse(stderr io.Writer, meta ioriclient.ResponseMeta, err error) {
	retry := false
	switch meta.Failure {
	case ioriclient.ResponseTransportFailure:
		retry = ioriclient.ExitCode(err) == 10
	case ioriclient.ResponseBodyFailure:
		retry = meta.HTTPStatus == http.StatusOK && ioriclient.ExitCode(err) == 10
	}
	switch meta.HTTPStatus {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		var remote *ioriclient.APIError
		retry = ioriclient.ExitCode(err) == 10 &&
			(!errors.As(err, &remote) || (remote.Reason == "DEPENDENCY_UNAVAILABLE" && remote.Retryable))
	}
	fmt.Fprintf(stderr, "Iori assignment response http=%d phase=%s retry=%t\n",
		meta.HTTPStatus, mutationResponsePhase(meta), retry && meta.RetryAfter == 0)
}

func mutationResponsePhase(meta ioriclient.ResponseMeta) string {
	switch meta.Failure {
	case ioriclient.ResponseTransportFailure:
		return "transport"
	case ioriclient.ResponseBodyFailure:
		return "body"
	default:
		return "response"
	}
}

func resumeAssignment(ctx context.Context, session profileSession, journal *cliintent.Journal,
	record cliintent.Record, stderr io.Writer,
) (mutationResult, error) {
	write, err := record.AssignmentRequest()
	if err != nil {
		return mutationResult{}, err
	}
	if record.Receipt != nil {
		op, meta, err := session.client.GetOperation(ctx, record.Receipt.OperationID)
		if err != nil {
			return mutationResult{meta: meta}, err
		}
		receipt, err := write.DecodeReceipt(op, session.actor.SubjectID)
		if err != nil || cliintent.TargetFrom(receipt.GetAddress()) != record.Receipt.Assignment.Target {
			return mutationResult{meta: meta}, errors.New("Iori operation address differs from the saved assignment")
		}
		return mutationResult{operation: op, meta: meta}, nil
	}
	if record.Attempt != nil && record.Attempt.Conflict != "" {
		return mutationResult{meta: ioriclient.ResponseMeta{RequestID: record.Attempt.RequestID}},
			fmt.Errorf("%w (%s)", errSavedConflict, record.Attempt.Conflict)
	}
	return applyAssignment(ctx, session, journal, write, stderr)
}
