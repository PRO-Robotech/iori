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

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
)

func main() {
	path := flag.String("config", "", "path to the protected retired route owner configuration")
	kubernetes := flag.Bool("kubernetes", false, "enforce the installed Kubernetes listener profile")
	flag.Parse()
	if *path == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "iori-retired-route-owner requires --config")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *path, *kubernetes); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, path string, kubernetes bool) error {
	server, release, err := apiconfig.OpenRetiredRouteOwner(ctx, path, kubernetes)
	if err != nil {
		return err
	}
	defer release()
	return apiserver.ServeOwner(ctx, server, "retired route owner")
}
