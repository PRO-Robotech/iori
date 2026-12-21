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
	sampler := flags.String("sampler-config", "", "path to the protected routed workload sampler configuration")
	nativeSampler := flags.String("native-sampler-config", "", "path to the protected native workload sampler configuration for --native-sampler-serve (Linux)")
	nativeServe := flags.Bool("native-sampler-serve", false, "serve a protected mTLS native observation endpoint (Linux)")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2
	}
	configs := 0
	for _, config := range []string{*path, *sampler, *nativeSampler} {
		if config != "" {
			configs++
		}
	}
	if configs != 1 || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "iori-workload-readback requires exactly one of --config, --sampler-config or --native-sampler-config")
		return 2
	}
	if (*nativeSampler != "") != *nativeServe {
		fmt.Fprintln(stderr, "--native-sampler-serve and --native-sampler-config must be used together")
		return 2
	}
	if err := run(ctx, *path, *sampler, *nativeSampler); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func run(ctx context.Context, path, sampler, nativeSampler string) error {
	if nativeSampler != "" {
		return serveNativeSampler(ctx, nativeSampler)
	}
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
