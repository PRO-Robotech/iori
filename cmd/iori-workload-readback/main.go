// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := dispatch(ctx, os.Args[1:], os.Stderr)
	stop()
	os.Exit(code)
}

func dispatch(ctx context.Context, args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("iori-workload-readback", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "path to the protected workload readback configuration")
	observation := flags.String("observation-api-config", "", "path to the route observation API identity and slot binding")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2
	}
	if (*path == "") == (*observation == "") || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "iori-workload-readback requires exactly one of --config or --observation-api-config")
		return 2
	}
	if err := run(ctx, *path, *observation); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func run(ctx context.Context, path, observation string) error {
	if observation != "" {
		server, release, err := apiconfig.OpenRouteObservationAPI(ctx, observation)
		if err != nil {
			return err
		}
		defer release()
		return apiserver.ServeOwner(ctx, server, "route observation API")
	}
	reader, publisher, closeStore, err := apiconfig.OpenWorkloadReadback(ctx, path)
	if err != nil {
		return err
	}
	defer closeStore()
	group, serving := errgroup.WithContext(ctx)
	group.Go(func() error { return apiserver.ServeOwner(serving, reader, "workload readback") })
	group.Go(func() error { return apiserver.ServeOwner(serving, publisher, "workload snapshot publisher") })
	return group.Wait()
}
