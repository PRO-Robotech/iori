// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"io"

	"github.com/PRO-Robotech/iori/internal/kindbaotls"
)

func runOpenBaoTLS(ctx context.Context, args []string, stderr io.Writer) int {
	const usage = "usage: iori-adapter openbao-tls prepare|maintain"
	if len(args) != 2 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	var err error
	switch args[1] {
	case "prepare":
		err = kindbaotls.Prepare()
	case "maintain":
		err = kindbaotls.Maintain(ctx, stderr)
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
