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
	"time"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
)

func main() {
	path := flag.String("config", "", "path to the Vault projection owner's configuration")
	mode := flag.String("mode", "", "proof or reconcile")
	interval := flag.Duration("interval", 0, "pause between reconciliation passes (reconcile mode only)")
	flag.Parse()
	if *path == "" || (*mode != "proof" && *mode != "reconcile") || flag.NArg() != 0 ||
		*interval < 0 || (*mode == "proof" && *interval != 0) {
		fmt.Fprintln(os.Stderr, "iori-vault-projection-owner requires --mode proof|reconcile and --config. Use --interval only in reconcile mode.")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *mode, *path, *interval); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, mode, path string, interval time.Duration) error {
	if mode == "reconcile" {
		if interval == 0 {
			return apiconfig.ReconcileVaultProjection(ctx, path)
		}
		reconcileLoop(ctx, interval, func(ctx context.Context) error {
			return apiconfig.ReconcileVaultProjection(ctx, path)
		}, func(err error) {
			fmt.Fprintln(os.Stderr, err)
		})
		return nil
	}
	server, closeOwner, err := apiconfig.OpenVaultProjectionProofOwner(ctx, path)
	if err != nil {
		return err
	}
	defer closeOwner()
	return apiserver.ServeOwner(ctx, server, "Vault projection proof owner")
}

func reconcileLoop(ctx context.Context, interval time.Duration, reconcile func(context.Context) error, report func(error)) {
	for ctx.Err() == nil {
		err := reconcile(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			report(err)
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
