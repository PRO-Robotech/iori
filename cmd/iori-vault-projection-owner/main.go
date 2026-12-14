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
	path := flag.String("config", "", "path to the Vault projection owner's configuration")
	mode := flag.String("mode", "", "proof or reconcile")
	flag.Parse()
	if *path == "" || (*mode != "proof" && *mode != "reconcile") || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "iori-vault-projection-owner requires --mode proof|reconcile and --config")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *mode, *path); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, mode, path string) error {
	if mode == "reconcile" {
		return apiconfig.ReconcileVaultProjection(ctx, path)
	}
	server, closeOwner, err := apiconfig.OpenVaultProjectionProofOwner(ctx, path)
	if err != nil {
		return err
	}
	defer closeOwner()
	return apiserver.ServeOwner(ctx, server, "Vault projection proof owner")
}
