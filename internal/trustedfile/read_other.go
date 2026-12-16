//go:build !unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package trustedfile

import "os"

func Read(string, int, bool) ([]byte, error) {
	return nil, ErrUnsafe
}

func OpenDirectory(string) (*os.File, error) {
	return nil, ErrUnsafe
}

func WritePrivate(string, []byte) error {
	return ErrUnsafe
}

func CreatePrivate(string, []byte) error {
	return ErrUnsafe
}
