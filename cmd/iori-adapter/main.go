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
	"syscall"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
)

const usage = "usage: iori-adapter <registry|kubernetes|route-reference|database-reference|openbao-binding-lease|openbao-binding-enrollment|openbao-user|openbao-workload|workload-delivery|portal-enroll|controller-enroll> --config PATH"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

type openListener func(context.Context, string) (*http.Server, func(), error)

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	mode := args[0]
	var open openListener
	switch mode {
	case "registry":
		open = openRegistry
	case "kubernetes":
		open = apiconfig.OpenKubernetesReadback
	case "route-reference":
		open = apiconfig.OpenRouteReferenceOwner
	case "database-reference":
		open = apiconfig.OpenInstalledDatabaseReferenceOwner
	case "openbao-binding-lease":
		open = apiconfig.OpenOpenBaoBindingLeaseOwner
	case "openbao-user":
		open = apiconfig.OpenVaultRoute
	case "openbao-workload":
		open = openWorkloadRoute
	case "workload-delivery":
		open = openWorkloadDelivery
	case "portal-enroll", "controller-enroll", "openbao-binding-enrollment":
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}

	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "path to the protected configuration for this mode")
	modeUsage := "usage: iori-adapter " + mode + " --config PATH"
	var receiptFile string
	if mode == "portal-enroll" {
		flags.StringVar(&receiptFile, "receipt-file", "", "path to retain the confirmed client ID for readiness")
		modeUsage += " [--receipt-file PATH]"
	}
	if err := flags.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, modeUsage)
		return 0
	} else if err != nil || *path == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, modeUsage)
		return 2
	}

	if mode == "portal-enroll" {
		attempt, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		if err := apiconfig.EnrollPortalClient(attempt, *path, receiptFile); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stdout, "Kaname portal client enrollment verified")
		return 0
	}
	if mode == "controller-enroll" {
		if err := apiconfig.EnrollControllerCredential(ctx, *path); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stdout, "Kaname controller credential enrollment verified")
		return 0
	}
	if mode == "openbao-binding-enrollment" {
		deadline, err := apiconfig.ManageOpenBaoBindingLease(ctx, *path)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if !deadline.IsZero() {
			fmt.Fprintln(stdout, deadline.Format(time.RFC3339Nano))
		}
		return 0
	}
	server, release, err := open(ctx, *path)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer release()
	if err := apiserver.ServeOwner(ctx, server, mode); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func openRegistry(_ context.Context, path string) (*http.Server, func(), error) {
	return apiconfig.OpenRegistryOwner(path)
}
