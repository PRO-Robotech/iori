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

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/migratecmd"
)

const usage = "Usage: iori-api serve --config ABSOLUTE_PATH [--kubernetes]\n       iori-api migrate --help"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	controller := false
	if len(args) != 0 {
		switch args[0] {
		case "migrate":
			return migratecmd.Run(args[1:], stdout, stderr)
		case "infrastructure-controller":
			controller = true
			args = args[1:]
		case "serve":
			args = args[1:]
		}
	}
	flags := flag.NewFlagSet("iori-api", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "path to the protected installation configuration")
	kubernetes := flags.Bool("kubernetes", false, "enforce the installed Kubernetes listener profile")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, usage)
		return 0
	} else if err != nil || *path == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if controller {
		if *kubernetes {
			return 2
		}
		if err := apiconfig.RunInfrastructureController(ctx, *path); err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	if err := serve(ctx, *path, *kubernetes); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func serve(ctx context.Context, path string, kubernetes bool) error {
	runtime, closeRuntime, err := apiconfig.OpenInstalledRuntime(ctx, path, kubernetes)
	if err != nil {
		return err
	}
	return errors.Join(runtime.Run(ctx), closeRuntime())
}
