//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
)

func runNativeSampler(context.Context, string, bool) error {
	return errors.New("native workload sampling requires Linux")
}

func serveNativeSampler(context.Context, string) error {
	return errors.New("native workload sampling requires Linux")
}
