// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

var errReservationWait = errors.New("Iori reservations do not wait for an application revision")

func parseRegistrationCommand(cmd *command, flags *flag.FlagSet, args []string) (command, error) {
	var input ioriclient.ReservationInput
	if cmd.name == "app create" {
		flags.StringVar(&input.ProjectID, "project", "", "Kaname project ID")
		flags.StringVar(&input.InitialEnvironmentName, "env-name", "", "first environment name")
	} else {
		flags.StringVar(&input.ApplicationID, "app", "", "Iori application ID")
	}
	flags.StringVar(&input.Name, "name", "", "resource name")
	flags.StringVar(&cmd.intentFile, "intent-file", "", "reservation recovery file")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return *cmd, err
	} else if err != nil || flags.NArg() != 0 || cmd.output != "json" {
		return *cmd, errors.New("invalid arguments for the Iori reservation")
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
	write, err := ioriclient.PrepareReservation(input)
	cmd.reservation = write
	return *cmd, err
}

func reserve(ctx context.Context, session profileSession, cmd command, stderr io.Writer) (mutationResult, error) {
	journal, err := cliintent.CreateReservation(ctx, cmd.intentFile, session.client.Origin(), session.actor, cmd.reservation)
	if err != nil {
		return mutationResult{}, err
	}
	defer journal.Close()
	return applyReservation(ctx, session, journal, cmd.reservation, stderr)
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
	result := mutationResult{operation: op, meta: meta}
	return result, journal.SaveReceipt(cliintent.Receipt{
		OperationID: op.GetId(), RequestID: meta.RequestID, ReservationTarget: cliintent.TargetFrom(address),
	})
}

func resumeReservation(ctx context.Context, session profileSession, journal *cliintent.Journal,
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
