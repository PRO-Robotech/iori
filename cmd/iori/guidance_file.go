// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"path/filepath"
	"strings"
	"unicode"
)

// guidanceFile returns one argument that is safe to paste into a command.
// Server workspace names never belong in the user's terminal.
func guidanceFile(ctx context.Context, path string) string {
	if path == "" {
		return "PATH"
	}
	if workspace := adminTunnelWorkspace(ctx); workspace != "" {
		if !validAdminTunnelFile(workspace, path) {
			return "PATH"
		}
		return filepath.Base(path)
	}
	if strings.HasPrefix(path, "-") {
		return "PATH"
	}
	for _, c := range path {
		if !unicode.IsLetter(c) && !unicode.IsDigit(c) && !strings.ContainsRune("._-/+@", c) {
			return "PATH"
		}
	}
	return path
}
