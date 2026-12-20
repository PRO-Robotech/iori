//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func openOpenBaoNativeAuditFile(path string) (*os.File, error) {
	directory, err := trustedfile.OpenDirectory(filepath.Dir(path))
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	defer directory.Close()
	return openOpenBaoNativeAuditFileAt(int(directory.Fd()), filepath.Base(path), false)
}

func openOpenBaoNativeAuditFileAt(directory int, name string, exactOwner bool) (*os.File, error) {
	fd, err := unix.Openat(directory, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 ||
		(stat.Uid != uint32(os.Geteuid()) && (exactOwner || stat.Uid != 0)) || stat.Mode&07777 != 0600 {
		_ = unix.Close(fd)
		return nil, dborderowner.ErrUnavailable
	}
	return os.NewFile(uintptr(fd), "iori-openbao-audit"), nil
}
