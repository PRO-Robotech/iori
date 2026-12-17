// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

const reconcileWakeupDelay = 2 * time.Second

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
			return apiconfig.ReconcileVaultProjection(ctx, path, nil)
		}
		return runPersistentReconciliation(ctx, path, interval, readiness)
	}
	server, closeOwner, err := apiconfig.OpenVaultProjectionProofOwner(ctx, path)
	if err != nil {
		return err
	}
	defer closeOwner()
	return apiserver.ServeOwner(ctx, server, "Vault projection proof owner")
}

func runPersistentReconciliation(ctx context.Context, path string, interval time.Duration, readiness string) error {
	if readiness != "" {
		if err := clearReadiness(readiness); err != nil {
			return err
		}
	}
	report := func(err error) { fmt.Fprintln(os.Stderr, err) }
	for ctx.Err() == nil {
		catalog, human, err := apiconfig.VaultProjectionReconcilePasses(path)
		if err != nil {
			report(err)
			if !waitForReconcile(ctx, interval, time.Now(), nil) {
				return nil
			}
			continue
		}
		if human == nil {
			return reconcileLoop(ctx, interval, catalog, report, readiness, nil)
		}
		wakeCtx, stop := context.WithCancel(ctx)
		wakeups := make(chan struct{}, 1)
		watchDone := make(chan struct{})
		go func() {
			defer close(watchDone)
			apiconfig.WatchVaultProjectionWakeups(wakeCtx, path, wakeups)
		}()
		defer func() {
			stop()
			<-watchDone
		}()
		return reconcileSplit(ctx, interval, catalog, human, report, readiness, wakeups)
	}
	return nil
}

func reconcileLoop(ctx context.Context, interval time.Duration, reconcile func(context.Context) error, report func(error), readiness string,
	wakeups <-chan struct{},
) error {
	if readiness != "" {
		if err := clearReadiness(readiness); err != nil {
			return err
		}
		defer func() { _ = clearReadiness(readiness) }()
	}
	return runReconcilePasses(ctx, interval, reconcile, wakeups, func(_ time.Time, reconcileErr error) error {
		if readiness != "" {
			if err := updateReadiness(readiness, reconcileErr); err != nil {
				return err
			}
		}
		if reconcileErr != nil {
			report(reconcileErr)
		}
		return nil
	})
}

func runReconcilePasses(ctx context.Context, interval time.Duration, reconcile func(context.Context) error, wakeups <-chan struct{},
	completed func(time.Time, error) error,
) error {
	fastRetry := false
	for ctx.Err() == nil {
		// This pass covers every hint received before it starts.
		select {
		case <-wakeups:
		default:
		}
		reconcileErr := reconcile(ctx)
		finishedAt := time.Now()
		if ctx.Err() != nil {
			return nil
		}
		if err := completed(finishedAt, reconcileErr); err != nil {
			return err
		}
		// These outcomes confirm that the journal closed the fence. A fresh
		// full pass can recover promptly even if no other wakeup arrives.
		fastRetry = !fastRetry && (errors.Is(reconcileErr, vaultprojection.ErrProjectionUnchanged) ||
			errors.Is(reconcileErr, vaultprojection.ErrProjectionSettledWithoutProof))
		delay := interval
		if fastRetry {
			delay = min(delay, reconcileWakeupDelay)
		}
		if !waitForReconcile(ctx, delay, finishedAt, wakeups) {
			return nil
		}
	}
	return nil
}

func waitForReconcile(ctx context.Context, interval time.Duration, finishedAt time.Time, wakeups <-chan struct{}) bool {
	periodic := time.NewTimer(interval)
	defer periodic.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-periodic.C:
		return true
	case <-wakeups:
	}
	// Bound the wakeup rate using the previous pass's completion time.
	remaining := time.Until(finishedAt.Add(reconcileWakeupDelay))
	if remaining <= 0 {
		return ctx.Err() == nil
	}
	coalesce := time.NewTimer(remaining)
	defer coalesce.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-periodic.C:
		return true
	case <-coalesce.C:
		return true
	}
}
