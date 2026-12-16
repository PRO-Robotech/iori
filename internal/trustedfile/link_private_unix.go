//go:build unix && !aix && !solaris

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package trustedfile

import "golang.org/x/sys/unix"

func linkPrivateAt(directory int, stage, name string) error {
	return unix.Linkat(directory, stage, directory, name, 0)
}
