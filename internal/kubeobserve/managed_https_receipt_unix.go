//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"os"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func lockManagedHTTPSReceipt(directory, name string) (func(), error) {
	dir, err := trustedfile.OpenDirectory(directory)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	var stat unix.Stat_t
	if unix.Fstat(int(dir.Fd()), &stat) != nil || int(stat.Uid) != os.Geteuid() || stat.Mode&0777 != 0700 {
		return nil, ErrManagedHTTPSReceipt
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	if unix.Fstat(fd, &stat) != nil || int(stat.Uid) != os.Geteuid() || stat.Mode&unix.S_IFMT != unix.S_IFREG ||
		stat.Mode&0777 != 0600 || stat.Nlink != 1 || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil || dir.Sync() != nil {
		_ = unix.Close(fd)
		return nil, ErrManagedHTTPSReceipt
	}
	return func() { _ = unix.Close(fd) }, nil
}
