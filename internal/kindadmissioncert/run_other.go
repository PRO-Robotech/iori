//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindadmissioncert

import (
	"context"
	"errors"
)

// Run requires the filesystem and projected mounts of a Linux Kind node.
func Run(context.Context, []string) error {
	return errors.New("kind-admission-cert requires Linux")
}
