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
	if len(os.Args) > 1 && os.Args[1] == "readiness" {
		os.Exit(probeReadiness(os.Args[2:], os.Stdout, os.Stderr))
	}
	path := flag.String("config", "", "path to the Vault projection owner's configuration")
	mode := flag.String("mode", "", "proof or reconcile")
	interval := flag.Duration("interval", 0, "pause between reconciliation passes (reconcile mode only)")
	readiness := flag.String("readiness-file", "", "write successful reconciliation readiness to this file (persistent reconcile mode only)")
	flag.Parse()
	if *path == "" || (*mode != "proof" && *mode != "reconcile") || flag.NArg() != 0 ||
		*interval < 0 || (*mode == "proof" && *interval != 0) {
		fmt.Fprintln(os.Stderr, "iori-vault-projection-owner requires --mode proof|reconcile and --config. Use --interval only in reconcile mode.")
		os.Exit(2)
	}
	if *readiness != "" && (*mode != "reconcile" || *interval == 0 || !validReadinessPath(*readiness)) {
		fmt.Fprintln(os.Stderr, "iori-vault-projection-owner --readiness-file requires an absolute path and a reconciliation interval")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *mode, *path, *interval, *readiness); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, mode, path string, interval time.Duration, readiness string) error {
	if mode == "reconcile" {
		if interval == 0 {
			return apiconfig.ReconcileVaultProjection(ctx, path)
		}
		return reconcileLoop(ctx, interval, func(ctx context.Context) error {
			return apiconfig.ReconcileVaultProjection(ctx, path)
		}, func(err error) {
			fmt.Fprintln(os.Stderr, err)
		}, readiness)
	}
	server, closeOwner, err := apiconfig.OpenVaultProjectionProofOwner(ctx, path)
	if err != nil {
		return err
	}
	defer closeOwner()
	return apiserver.ServeOwner(ctx, server, "Vault projection proof owner")
}

func reconcileLoop(ctx context.Context, interval time.Duration, reconcile func(context.Context) error, report func(error), readiness string) error {
	if readiness != "" {
		if err := clearReadiness(readiness); err != nil {
			return err
		}
		defer func() { _ = clearReadiness(readiness) }()
	}
	for ctx.Err() == nil {
		reconcileErr := reconcile(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if readiness != "" {
			if err := updateReadiness(readiness, reconcileErr); err != nil {
				return err
			}
		}
		if reconcileErr != nil {
			report(reconcileErr)
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
	return nil
}
