// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
)

func main() {
	path := flag.String("config", "", "path to the protected assignment controller configuration")
	flag.Parse()
	if *path == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "iori-controller requires --config")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *path); err != nil {
		slog.Error("assignment controller failed", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, path string) error {
	controller, interval, closeAll, err := apiconfig.OpenAssignmentController(path)
	if err != nil {
		return err
	}
	defer closeAll()
	for ctx.Err() == nil {
		controller.Poll(ctx, func(event assignmentcontroller.Event) {
			fields := []any{"project", event.Address.ProjectID, "environment", event.Address.EnvironmentID,
				"generation", event.Generation, "revision", event.Revision}
			if event.Err != nil {
				slog.Warn("protected assignment reconciliation deferred", append(fields, "error", event.Err)...)
			} else {
				slog.Info("protected assignment gates confirmed open", fields...)
			}
		})
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return nil
}
