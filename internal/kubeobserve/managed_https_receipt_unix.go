//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"os"

	"golang.org/x/sys/unix"
)

func lockManagedHTTPSReceipt(dir *os.File, name string, create bool) (func(), error) {
	var stat unix.Stat_t
	flags := unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	if create {
		flags |= unix.O_RDWR | unix.O_CREAT
	}
	fd, err := unix.Openat(int(dir.Fd()), name, flags, 0600)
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
