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

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
)

func main() {
	path := flag.String("config", "", "path to the protected workload plan owner configuration")
	flag.Parse()
	if *path == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "iori-workload-plan-owner requires --config")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *path); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, path string) error {
	reader, publisher, closeStore, err := apiconfig.OpenWorkloadPlanOwner(ctx, path)
	if err != nil {
		return err
	}
	defer closeStore()
	group, serving := errgroup.WithContext(ctx)
	group.Go(func() error { return apiserver.ServeOwner(serving, reader, "workload plan reader") })
	group.Go(func() error { return apiserver.ServeOwner(serving, publisher, "workload plan provisioner") })
	return group.Wait()
}
