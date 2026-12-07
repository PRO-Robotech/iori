//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
)

func runWorkload(context.Context, string) error {
	return errors.New("the protected Vault workload route requires Linux")
}
