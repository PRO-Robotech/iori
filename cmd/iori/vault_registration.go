// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"io"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func runVaultRegistration(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	session, code, err := profileClient(ctx, cmd.profile, boundWithRegistration)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return code
	}
	defer session.client.CloseIdleConnections()
	driver := session.nativeRegistration
	if driver == nil {
		fmt.Fprintln(stderr, "Kaname registration requires iori auth login --registration")
		return 3
	}
	if driver.unavailable != nil {
		fmt.Fprintln(stderr, driver.unavailable)
		return 3
	}
	origin, meta, err := session.client.GetOperation(ctx, cmd.operationID)
	if err != nil {
		writeRequestError(stderr, meta, err)
		return ioriclient.ExitCode(err)
	}
	kind, _, _ := vaultCommand(cmd.name)
	write, err := ioriclient.PrepareNativeVaultRegistration(origin, kind, session.actor.SubjectID)
	if err != nil {
		writeRequestError(stderr, meta, err)
		return ioriclient.ExitCode(err)
	}
	version, meta, err := driver.registerChild(ctx, write.Child, session.actor.SubjectID)
	if err != nil {
		writeRequestError(stderr, meta, err)
		return ioriclient.ExitCode(err)
	}
	result, meta, err := session.client.ConfirmVaultRegistration(ctx, write, version, session.actor.SubjectID)
	if err != nil {
		writeRequestError(stderr, meta, err)
		return ioriclient.ExitCode(err)
	}
	if err := writeResult(stdout, "operation get", result); err != nil {
		fmt.Fprintln(stderr, "cannot write the Iori response")
		return 1
	}
	return 0
}
