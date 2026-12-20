// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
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
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const usage = "usage: iori-wal-owner [postgres-wal|kaname-history] --config PATH\n       iori-wal-owner bootstrap-closed --help"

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
	case "bootstrap-closed":
		return bootstrapClosed(ctx, args, stdout, stderr)
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}

	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "path to the protected configuration for this mode")
	modeUsage := "usage: iori-wal-owner " + mode + " --config PATH"
	var walController bool
	if mode == "postgres-wal" {
		flags.BoolVar(&walController, "wal-controller", false, "reconcile the standalone Kind WAL installation")
		modeUsage += " [--wal-controller]"
	}
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, modeUsage)
		return 0
	} else if err != nil || *path == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, modeUsage)
		return 2
	}
	serveOwner := func(ctx context.Context) error { return serve(ctx, open, *path, listener) }
	var err error
	if walController {
		err = apiconfig.RunWithKindWALController(ctx, false, serveOwner)
	} else {
		err = serveOwner(ctx)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func bootstrapClosed(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const modeUsage = "usage: iori-wal-owner bootstrap-closed --origin HTTPS_IP_ORIGIN --ca-file PATH --token-file PATH --namespace NAMESPACE --name NAME --installation-id ID [--expected-uid UID] [--profile PROFILE]"
	flags := flag.NewFlagSet("bootstrap-closed", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var config apiconfig.ClosedWALBootstrapConfig
	flags.StringVar(&config.Origin, "origin", "", "Kubernetes API origin with a literal IP address")
	flags.StringVar(&config.CAFile, "ca-file", "", "protected Kubernetes API CA file")
	flags.StringVar(&config.TokenFile, "token-file", "", "protected Kubernetes API token file")
	flags.StringVar(&config.Namespace, "namespace", "", "namespace of the closed WAL admission")
	flags.StringVar(&config.Name, "name", "", "name of the closed WAL admission")
	flags.StringVar(&config.InstallationID, "installation-id", "", "expected installation ID")
	flags.StringVar(&config.UID, "expected-uid", "", "known UID of the first closed WAL admission")
	profile := flags.String("profile", "", "expected WAL admission profile (production or kind-single-node)")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, modeUsage)
		return 0
	} else if err != nil || flags.NArg() != 0 || config.Origin == "" || config.CAFile == "" || config.TokenFile == "" ||
		config.Namespace == "" || config.Name == "" || config.InstallationID == "" {
		fmt.Fprintln(stderr, modeUsage)
		return 2
	}
	config.Profile = walauthority.Profile(*profile)
	receipt, err := apiconfig.VerifyInitialClosedWALAdmission(ctx, config)
	if err == nil {
		err = json.NewEncoder(stdout).Encode(receipt)
	}
	if err != nil {
		fmt.Fprintf(stderr, "verify initial closed WAL admission: %v\n", err)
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
