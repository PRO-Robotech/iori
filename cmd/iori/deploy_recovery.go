// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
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
	if err != nil {
		return false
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
		reportDeployRevisionCheck(cmd, target.EnvironmentID, stderr)
	} else {
		reportDeployResume(ctx, cmd, journal.Path(), stderr)
	}
	return true
}

func reportDeployResume(ctx context.Context, cmd command, path string, stderr io.Writer) {
	prefix, profile := deployGuidanceCommand(cmd)
	argument := guidanceFile(ctx, path)
	if argument == "PATH" {
		fmt.Fprintf(stderr, "To recover the write, use %sresume --intent-file PATH --wait%s with the original intent path, sign-in and active account.\n",
			prefix, profile)
		return
	}
	fmt.Fprintf(stderr, "Recover the saved write with its original revision, sign-in and active account.\n  %sresume --intent-file %s --wait%s\n",
		prefix, argument, profile)
}

func reportDeployRevisionCheck(cmd command, envID string, stderr io.Writer) {
	prefix, profile := deployGuidanceCommand(cmd)
	fmt.Fprintf(stderr, "Check the current declaration and revision before editing again.\n  %sspec export env/%s%s\n", prefix, envID, profile)
}

func deployGuidanceCommand(cmd command) (prefix, profile string) {
	if cmd.inConsole {
		return "", ""
	}
	return "iori ", " --profile " + cmd.profile
}
