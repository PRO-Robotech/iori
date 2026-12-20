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

func OpenJournalVolume(string, bool, ...int) (*os.File, error) { return nil, ErrUnsafe }

func WritePrivate(string, []byte) error {
	return ErrUnsafe
}

func CreatePrivate(string, []byte) error {
	return ErrUnsafe
}

func CheckPrivateDirectory(*os.File) error { return ErrUnsafe }

func ReadPrivateAt(*os.File, string, int) ([]byte, error) { return nil, ErrUnsafe }

func WritePrivateAt(*os.File, string, []byte) error { return ErrUnsafe }

func CreatePrivateAt(*os.File, string, []byte) error { return ErrUnsafe }
