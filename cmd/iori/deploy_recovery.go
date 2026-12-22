// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func reportSavedDeployRecovery(ctx context.Context, session profileSession, cmd command,
	address *ioriv1.EnvironmentAddress, spec *ioriv1.ApplicationSpec, stderr io.Writer,
) bool {
	if cmd.intentFile == "" {
		return false
	}
	specPath, err := filepath.Abs(cmd.specFile)
	if err != nil {
		return false
	}
	// An in-flight command may hold the same journal lock. Keep this
	// diagnostic lookup bounded and leave the original error in place.
	lookup, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	journal, err := cliintent.Open(lookup, cmd.intentFile)
	if errors.Is(err, cliintent.ErrNotFound) {
		return false
	}
	if err != nil {
		fmt.Fprintln(stderr, "Iori could not verify the saved intent. Keep the file for diagnosis.")
		return true
	}
	defer journal.Close()
	record := journal.Record()
	target := cliintent.TargetFrom(address)
	if record.Kind != cliintent.Deploy || record.Target != target ||
		record.Source != (cliintent.Source{SpecPath: specPath}) ||
		record.CheckIdentity(session.client.Origin(), session.actor) != nil {
		return false
	}
	input := &ioriv1.ReplaceSpecInput{WritePrecondition: record.WritePrecondition, Spec: spec}
	body, err := ioriclient.EncodeReplaceSpec(input)
	if err != nil || record.CheckBody(target, body) != nil {
		return false
	}
	if record.Attempt != nil && record.Attempt.Conflict != "" {
		reportDeployConflict(ctx, stderr, target.EnvironmentID, record.Attempt.Conflict)
	} else {
		reportDeployResume(ctx, journal.Path(), stderr)
	}
	return true
}

func reportDeployResume(ctx context.Context, path string, stderr io.Writer) {
	argument := guidanceFile(ctx, path)
	recover := revisionRecoveryCommand(ctx, "resume --intent-file "+argument+" --wait")
	if argument == "PATH" {
		fmt.Fprintf(stderr, "To recover the write, use %s with the original intent path, sign-in and active account.\n", recover)
		return
	}
	fmt.Fprintf(stderr, "Recover the saved write with its original revision, sign-in and active account.\n  %s\n", recover)
}

func reportDeployConflict(ctx context.Context, stderr io.Writer, envID, reason string) {
	switch reason {
	case "SPEC_CONFLICT":
		fmt.Fprintf(stderr, "Check the current declaration and revision before editing again.\n  %s\n",
			revisionRecoveryCommand(ctx, "spec export env/"+envID))
	case "ASSIGNMENT_CONFLICT":
		fmt.Fprintf(stderr, "Check the current controller assignment for this environment.\n  %s\n",
			revisionRecoveryCommand(ctx, "get assignment --env env/"+envID))
	case "IDEMPOTENCY_CONFLICT":
		fmt.Fprintf(stderr, "Iori found a different request for this intent. Keep the saved intent. If you recorded an operation ID, inspect it with %s.\n",
			revisionRecoveryCommand(ctx, "operation get --id IOR_ID"))
	default:
		fmt.Fprintln(stderr, "The saved intent has a conflict. Keep the file for diagnosis.")
	}
}
