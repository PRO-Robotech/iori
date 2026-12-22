// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"testing"

	"github.com/PRO-Robotech/iori/internal/testfs"
)

// Projection readers require private directories even with a group-writable umask.
func protectedFixtureDir(t *testing.T) string {
	t.Helper()
	return testfs.PrivateDir(t)
}
