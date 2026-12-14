// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"

	"github.com/PRO-Robotech/iori/internal/migratecmd"
)

func main() {
	os.Exit(migratecmd.Run(os.Args[1:], os.Stdout, os.Stderr))
}
