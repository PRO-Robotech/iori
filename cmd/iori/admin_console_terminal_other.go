//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"io"
)

func openAdminConsoleTerminal(context.Context, io.Reader, io.Writer) (adminAttachTerminal, error) {
	return nil, nil
}
