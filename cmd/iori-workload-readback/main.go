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
	nativeSampler := flag.String("native-sampler-config", "", "path to the protected native workload sampler configuration (Linux)")
	nativeWindow := flag.Bool("native-sampler-window", false, "select one point in a native observation window over private stdin and stdout")
	nativeServe := flag.Bool("native-sampler-serve", false, "serve a protected mTLS native observation endpoint (Linux)")
	flag.Parse()
	configs := 0
	for _, config := range []string{*path, *sampler, *nativeSampler} {
		if config != "" {
			configs++
		}
	}
	if configs != 1 || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "iori-workload-readback requires exactly one of --config, --sampler-config or --native-sampler-config")
		os.Exit(2)
	}
	if *nativeWindow && *nativeSampler == "" {
		fmt.Fprintln(os.Stderr, "--native-sampler-window requires --native-sampler-config")
		os.Exit(2)
	}
	if *nativeServe && (*nativeSampler == "" || *nativeWindow) {
		fmt.Fprintln(os.Stderr, "--native-sampler-serve requires --native-sampler-config and is exclusive with --native-sampler-window")
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *path, *sampler, *nativeSampler, *nativeWindow, *nativeServe); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, path, sampler, nativeSampler string, nativeWindow, nativeServe bool) error {
	if nativeServe {
		return serveNativeSampler(ctx, nativeSampler)
	}
	if nativeSampler != "" {
		return runNativeSampler(ctx, nativeSampler, nativeWindow)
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
