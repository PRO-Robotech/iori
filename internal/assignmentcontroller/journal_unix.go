//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"os"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

// PrepareJournalVolume creates the private journal subdirectory on an installed
// persistent volume. Kubernetes can mount this subdirectory directly into the
// controller. An existing private directory is reused with all of its state.
func PrepareJournalVolume(volume string) error {
	dir, err := trustedfile.OpenJournalVolume(volume, true)
	if err != nil {
		return errJournal
	}
	return dir.Close()
}

const directoryLockName = ".controller.lock"

func lockDirectory(dir *os.File) (*os.File, error) {
	if trustedfile.CheckPrivateDirectory(dir) != nil {
		return nil, errJournal
	}
	fd, err := unix.Openat(int(dir.Fd()), directoryLockName, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, errJournal
	}
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || int(stat.Uid) != os.Geteuid() || stat.Mode&unix.S_IFMT != unix.S_IFREG ||
		stat.Mode&0777 != 0600 || stat.Nlink != 1 || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		_ = unix.Close(fd)
		return nil, errJournal
	}
	return os.NewFile(uintptr(fd), directoryLockName), nil
}

func holdsDirectoryLock(dir, lock *os.File) bool {
	var held, current unix.Stat_t
	return lock != nil && unix.Fstat(int(lock.Fd()), &held) == nil &&
		unix.Fstatat(int(dir.Fd()), directoryLockName, &current, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		held.Dev == current.Dev && held.Ino == current.Ino && current.Nlink == 1 &&
		int(current.Uid) == os.Geteuid() && current.Mode&(unix.S_IFMT|0777) == unix.S_IFREG|0600
}
