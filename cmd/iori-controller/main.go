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
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"golang.org/x/sync/errgroup"
)

const usage = "usage: iori-controller [reconcile] --config PATH [--readiness-file PATH] [--install-readiness-file PATH] [--wal-controller]\n" +
	"       iori-controller admission --config PATH\n" +
	"       iori-controller enroll --config PATH --projection PATH\n" +
	"       iori-controller prepare-state --volume PATH\n" +
	"       iori-controller readiness --file PATH [--signal discovery|installation] [--max-age DURATION]"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := dispatch(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func dispatch(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	admission := false
	if len(args) > 0 {
		switch args[0] {
		case "enroll":
			return enroll(ctx, args[1:], stdout, stderr)
		case "prepare-state":
			return prepareState(args[1:], stdout, stderr)
		case "readiness":
			return probeReadiness(args[1:], stdout, stderr)
		case "admission":
			admission = true
			args = args[1:]
		case "reconcile":
			args = args[1:]
		}
	}
	flags := flag.NewFlagSet("iori-controller", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "path to the protected configuration for this mode")
	var readinessPath, installationPath string
	var walController bool
	if !admission {
		flags.BoolVar(&walController, "wal-controller", false, "reconcile the Kind WAL admission and database client policy")
		flags.StringVar(&readinessPath, "readiness-file", "", "write the last successful assignment discovery to this file")
		flags.StringVar(&installationPath, "install-readiness-file", "", "write a heartbeat from the installed polling loop")
	}
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, usage)
		return 0
	} else if err != nil || *path == "" || flags.NArg() != 0 ||
		(readinessPath != "" && !validReadinessPath(readinessPath)) ||
		(installationPath != "" && (!validReadinessPath(installationPath) || installationPath == readinessPath)) {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	var err error
	if admission {
		err = serveAdmission(ctx, *path)
	} else if walController {
		err = apiconfig.RunWithKindWALController(ctx, true, func(ctx context.Context) error {
			return reconcile(ctx, *path, readinessPath, installationPath)
		})
	} else {
		err = reconcile(ctx, *path, readinessPath, installationPath)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func enroll(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const enrollmentUsage = "usage: iori-controller enroll --config PATH --projection PATH"
	flags := flag.NewFlagSet("iori-controller enroll", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "path to the protected enrollment configuration")
	projection := flags.String("projection", "", "directory for the enrolled credential projection")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, enrollmentUsage)
		return 0
	} else if err != nil || *path == "" || !validReadinessPath(*projection) || flags.NArg() != 0 {
		fmt.Fprintln(stderr, enrollmentUsage)
		return 2
	}
	if err := apiconfig.EnrollProjectedControllerCredential(ctx, *path, *projection); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, "Kaname controller credential enrollment and projection verified")
	return 0
}

func prepareState(args []string, stdout, stderr io.Writer) int {
	const stateUsage = "usage: iori-controller prepare-state --volume PATH"
	flags := flag.NewFlagSet("iori-controller prepare-state", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	volume := flags.String("volume", "", "path to the installed persistent journal volume")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, stateUsage)
		return 0
	} else if err != nil || *volume == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, stateUsage)
		return 2
	}
	if err := assignmentcontroller.PrepareJournalVolume(*volume); err != nil {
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

func reconcile(ctx context.Context, path, readinessPath, installationPath string) error {
	for _, marker := range []string{readinessPath, installationPath} {
		if marker == "" {
			continue
		}
		if err := clearDiscoveryReadiness(marker); err != nil {
			return err
		}
		defer func() { _ = clearDiscoveryReadiness(marker) }()
	}
	runtime, err := apiconfig.OpenAssignmentController(ctx, path, installationPath != "")
	if err != nil {
		return err
	}
	defer runtime.Close()
	if runtime.Admission == nil && runtime.DatabaseDirectory == nil {
		return reconcileLoop(ctx, runtime, readinessPath, installationPath)
	}
	listeners := []struct {
		name   string
		server *http.Server
		bound  net.Listener
	}{
		{name: "native create admission", server: runtime.Admission},
		{name: "database order directory", server: runtime.DatabaseDirectory},
	}
	for i := range listeners {
		endpoint := &listeners[i]
		if endpoint.server == nil {
			continue
		}
		endpoint.bound, err = (&net.ListenConfig{}).Listen(ctx, "tcp", endpoint.server.Addr)
		if err != nil {
			return fmt.Errorf("could not bind the %s listener: %w", endpoint.name, err)
		}
		defer endpoint.bound.Close()
	}
	group, runCtx := errgroup.WithContext(ctx)
	for _, endpoint := range listeners {
		if endpoint.bound != nil {
			group.Go(func() error {
				return apiserver.ServeBoundOwner(runCtx, endpoint.bound, endpoint.server, endpoint.name)
			})
		}
	}
	group.Go(func() error {
		return reconcileLoop(runCtx, runtime, readinessPath, installationPath)
	})
	return group.Wait()
}

func reconcileLoop(ctx context.Context, runtime *apiconfig.AssignmentControllerRuntime, readinessPath, installationPath string) error {
	emit := func(event assignmentcontroller.Event) {
		fields := []any{"project", event.Address.ProjectID, "environment", event.Address.EnvironmentID,
			"generation", event.Generation, "revision", event.Revision}
		if event.Err != nil {
			slog.Warn("protected assignment reconciliation deferred", append(fields, "error", event.Err)...)
		} else {
			slog.Info("protected assignment gates confirmed open", fields...)
		}
	}
	if runtime.Run != nil {
		return runWithReadiness(ctx, runtime.Run, emit, readinessPath, installationPath)
	}
	for ctx.Err() == nil {
		if readinessPath == "" && installationPath == "" {
			if err := runtime.Poll(ctx, emit, nil); err != nil {
				return err
			}
		} else {
			pollCtx, cancel := context.WithCancel(ctx)
			var markerErr error
			pollErr := runtime.Poll(pollCtx, emit, func(discoveryErr error) {
				markerErr = updateLoopReadiness(pollCtx, readinessPath, installationPath, discoveryErr)
				if markerErr != nil {
					cancel()
				}
			})
			cancel()
			if markerErr != nil {
				return markerErr
			}
			if pollErr != nil && ctx.Err() == nil {
				return pollErr
			}
		}
		timer := time.NewTimer(runtime.Interval)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return nil
}

func runWithReadiness(ctx context.Context, run apiconfig.AssignmentControllerPoll, emit func(assignmentcontroller.Event),
	readinessPath, installationPath string,
) error {
	if readinessPath == "" && installationPath == "" {
		return run(ctx, emit, nil)
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var markerErr error
	runErr := run(runCtx, emit, func(discoveryErr error) {
		if markerErr == nil {
			markerErr = updateLoopReadiness(runCtx, readinessPath, installationPath, discoveryErr)
		}
		if markerErr != nil {
			cancel()
		}
	})
	if markerErr != nil {
		return markerErr
	}
	if ctx.Err() != nil {
		return nil
	}
	return runErr
}
