//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindzottrust

import (
	"context"
	"errors"
)

// Run requires the filesystem and projected mounts of a Linux Kind node.
func Run(context.Context, []string) error {
	return errors.New("kind-zot-trust requires Linux")
}
