//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"os"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func openManagedHTTPSIssuerDirectory(path string) (*os.File, error) {
	if !routeIssuerAbsolutePath(path) {
		return nil, errRouteIssuerState
	}
	dir, err := trustedfile.OpenDirectory(path)
	if err != nil {
		return nil, errRouteIssuerState
	}
	var stat unix.Stat_t
	if unix.Fstat(int(dir.Fd()), &stat) != nil || int(stat.Uid) != os.Geteuid() || stat.Mode&0777 != 0700 || dir.Sync() != nil {
		_ = dir.Close()
		return nil, errRouteIssuerState
	}
	return dir, nil
}

func checkManagedHTTPSIssuerDirectory(path string) error {
	directory, err := openManagedHTTPSIssuerDirectory(path)
	if err != nil {
		return err
	}
	return directory.Close()
}

func lockManagedHTTPSIssuerState(path, name string) (func(), error) {
	fd, err := openManagedHTTPSIssuerLock(path, name, unix.O_RDWR|unix.O_CREAT)
	if err != nil {
		return nil, err
	}
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		_ = unix.Close(fd)
		return nil, errRouteIssuerState
	}
	return func() { _ = unix.Close(fd) }, nil
}

func openManagedHTTPSIssuerLock(path, name string, flags int) (int, error) {
	directory, err := openManagedHTTPSIssuerDirectory(path)
	if err != nil {
		return -1, err
	}
	defer directory.Close()
	fd, err := unix.Openat(int(directory.Fd()), name, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return -1, errRouteIssuerState
	}
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || int(stat.Uid) != os.Geteuid() || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0777 != 0600 ||
		stat.Nlink != 1 || (flags&unix.O_CREAT != 0 && directory.Sync() != nil) {
		_ = unix.Close(fd)
		return -1, errRouteIssuerState
	}
	return fd, nil
}
