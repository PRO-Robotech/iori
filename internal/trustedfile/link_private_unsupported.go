//go:build aix || solaris

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package trustedfile

func linkPrivateAt(int, string, string) error {
	return ErrUnsafe
}
