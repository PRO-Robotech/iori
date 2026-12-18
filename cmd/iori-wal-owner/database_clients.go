// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"io"
)

func runDatabaseClients(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usage = "usage: iori-wal-owner database-clients --config PATH [--open]"
	flags := flag.NewFlagSet("database-clients", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "path to the protected Kind client policy configuration")
	open := flags.Bool("open", false, "open the policy after WAL genesis")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, usage)
		return 0
	} else if err != nil || *path == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if err := apiconfig.ConfigureKindDatabaseClients(ctx, *path, *open); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, "Kind PostgreSQL client policy confirmed")
	return 0
}
