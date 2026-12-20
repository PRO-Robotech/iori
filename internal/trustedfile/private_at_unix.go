//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package trustedfile

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// CheckPrivateDirectory verifies the caller owns the open 0700 directory.
func CheckPrivateDirectory(directory *os.File) error {
	var stat unix.Stat_t
	if directory == nil || unix.Fstat(int(directory.Fd()), &stat) != nil ||
		int(stat.Uid) != os.Geteuid() || stat.Mode&(unix.S_IFMT|0777) != unix.S_IFDIR|0700 {
		return ErrUnsafe
	}
	return nil
}

// ReadPrivateAt reads an owner-only file inside a pinned private directory.
// It returns os.ErrNotExist when the entry is absent.
func ReadPrivateAt(directory *os.File, name string, limit int) ([]byte, error) {
	if !privateEntryName(name) || CheckPrivateDirectory(directory) != nil {
		return nil, ErrUnsafe
	}
	return readAt(directory, name, limit, true)
}

// WritePrivateAt atomically replaces an owner-only file in the pinned directory.
func WritePrivateAt(directory *os.File, name string, raw []byte) error {
	if !privateEntryName(name) || CheckPrivateDirectory(directory) != nil {
		return ErrUnsafe
	}
	return publishPrivateAt(directory, name, raw, true)
}

// CreatePrivateAt durably publishes a private file without replacing an entry.
func CreatePrivateAt(directory *os.File, name string, raw []byte) error {
	if !privateEntryName(name) || CheckPrivateDirectory(directory) != nil {
		return ErrUnsafe
	}
	return publishPrivateAt(directory, name, raw, false)
}

func privateEntryName(name string) bool {
	return name != "" && name != "." && name != ".." && !filepath.IsAbs(name) && filepath.Base(name) == name
}
