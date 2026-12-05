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
	path := flag.String("config", "", "path to the protected workload readback configuration")
	sampler := flag.String("sampler-config", "", "path to the protected routed workload sampler configuration")
	flag.Parse()
	if (*path == "") == (*sampler == "") || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "iori-workload-readback requires either --config or --sampler-config")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *path, *sampler); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, path, sampler string) error {
	if sampler != "" {
		server, err := apiconfig.OpenRoutedWorkloadSampler(sampler)
		if err != nil {
			return err
		}
		return apiserver.ServeOwner(ctx, server, "routed workload sampler")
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
