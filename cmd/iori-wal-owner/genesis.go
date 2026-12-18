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

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/walgenesis"
)

const genesisUsage = "usage: iori-wal-owner genesis --config PATH"

func runGenesis(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("genesis", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "path to the protected Kind WAL genesis configuration")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, genesisUsage)
		return 0
	} else if err != nil || *path == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, genesisUsage)
		return 2
	}

	revision, err := apiconfig.PublishKindWALGenesis(ctx, *path)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	err = json.NewEncoder(stdout).Encode(struct {
		Profile         walgenesis.Profile          `json:"profile"`
		ResourceVersion kubeobserve.ResourceVersion `json:"resourceVersion"`
	}{walgenesis.ProfileKindSingleNode, revision})
	if err != nil {
		fmt.Fprintln(stderr, "WAL genesis published, receipt output failed")
		return 1
	}
	return 0
}
