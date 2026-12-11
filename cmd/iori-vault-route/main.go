// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
)

func main() {
	path := flag.String("config", "", "path to the protected Vault route configuration")
	workloadPath := flag.String("workload-config", "", "path to the protected Vault workload route configuration (Linux)")
	flag.Parse()
	if (*path == "") == (*workloadPath == "") || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "iori-vault-route requires exactly one of --config or --workload-config")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	runRoute, config := run, *path
	if *workloadPath != "" {
		runRoute, config = runWorkload, *workloadPath
	}
	if err := runRoute(ctx, config); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, path string) error {
	server, release, err := apiconfig.OpenVaultRoute(ctx, path)
	if err != nil {
		return err
	}
	defer release()
	return apiserver.ServeOwner(ctx, server, "protected Vault route")
}
