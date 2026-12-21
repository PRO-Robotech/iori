// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
)

const usage = "usage: iori-wal-owner [postgres-wal|kaname-history] --config PATH\n       iori-wal-owner kind-controller [--wal-clients]"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

type openOwner func(context.Context, string) (*http.Server, func() error, error)

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(stdout, usage)
		return 0
	}

	// The original flag-only command remains a WAL entry point.
	mode := "postgres-wal"
	if !strings.HasPrefix(args[0], "-") {
		mode, args = args[0], args[1:]
	}
	var open openOwner
	var listener string
	switch mode {
	case "postgres-wal":
		open, listener = apiconfig.OpenWALOwner, "WAL owner"
	case "kaname-history":
		open, listener = openHistoryOwner, "Kaname registration history owner"
	case "kind-controller":
		return runKindController(ctx, args, stdout, stderr)
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}

	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "path to the protected configuration for this mode")
	modeUsage := "usage: iori-wal-owner " + mode + " --config PATH"
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, modeUsage)
		return 0
	} else if err != nil || *path == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, modeUsage)
		return 2
	}
	err := serve(ctx, open, *path, listener)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func runKindController(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const syntax = "usage: iori-wal-owner kind-controller [--wal-clients]"
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(stdout, syntax)
		return 0
	}
	if len(args) > 1 || len(args) == 1 && args[0] != "--wal-clients" {
		fmt.Fprintln(stderr, syntax)
		return 2
	}
	if err := apiconfig.RunLocalKindWALController(ctx, len(args) == 1); err != nil {
		if err == context.Canceled && ctx.Err() == context.Canceled {
			return 0
		}
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func openHistoryOwner(_ context.Context, path string) (*http.Server, func() error, error) {
	return apiconfig.OpenKanameHistoryOwner(path)
}

func serve(ctx context.Context, open openOwner, path, listener string) (err error) {
	server, closeOwner, err := open(ctx, path)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := closeOwner(); err == nil {
			err = closeErr
		}
	}()
	return apiserver.ServeOwner(ctx, server, listener)
}
