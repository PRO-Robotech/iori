// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
)

func runDatabaseQualification(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "install" {
		fmt.Fprintln(stderr, "expected iori admin database-qualification install")
		return 2
	}
	flags := newCommandFlags("admin database-qualification install")
	configPath := flags.String("config", "", "trusted installer configuration")
	evidencePath := flags.String("evidence", "", "signed qualification artifact")
	if err := flags.parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, adminUsage)
		return 0
	} else if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if *configPath == "" || *evidencePath == "" {
		fmt.Fprintln(stderr, flags.argumentError("database-qualification install requires --config and --evidence"))
		return 2
	}
	if err := apiconfig.InstallCNPGQualificationApproval(ctx, *configPath, *evidencePath); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if _, err := fmt.Fprintln(stdout, "CNPG qualification approval installed"); err != nil {
		return 1
	}
	return 0
}
