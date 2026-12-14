// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
)

const usage = "usage: iori-controller [reconcile|admission] --config PATH"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := dispatch(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func dispatch(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	start := reconcile
	if len(args) > 0 {
		switch args[0] {
		case "admission":
			start = serveAdmission
			args = args[1:]
		case "reconcile":
			args = args[1:]
		}
	}
	flags := flag.NewFlagSet("iori-controller", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "path to the protected configuration for this mode")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, usage)
		return 0
	} else if err != nil || *path == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if err := start(ctx, *path); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func serveAdmission(ctx context.Context, path string) error {
	server, err := apiconfig.OpenLaunchAdmission(path)
	if err != nil {
		return err
	}
	return apiserver.ServeOwner(ctx, server, "launcher admission")
}

func reconcile(ctx context.Context, path string) error {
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
