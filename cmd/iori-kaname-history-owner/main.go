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
	path := flag.String("config", "", "path to the protected Kaname registration history owner configuration")
	flag.Parse()
	if *path == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "iori-kaname-history-owner requires --config")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *path); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, path string) (err error) {
	server, closeOwner, err := apiconfig.OpenKanameHistoryOwner(path)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := closeOwner(); err == nil {
			err = closeErr
		}
	}()
	return apiserver.ServeOwner(ctx, server, "Kaname registration history owner")
}
