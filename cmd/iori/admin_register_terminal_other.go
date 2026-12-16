//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"io"
	"os"
)

func openAdminRegistrationTerminal(context.Context, *os.File) (io.Reader, func() error, error) {
	return nil, nil, errors.New("Cannot protect terminal echo on this platform. Use a protected input stream as described in iori admin register --help.")
}
