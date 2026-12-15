//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

// PrepareJournalVolume creates the private journal subdirectory on an installed
// persistent volume. Kubernetes can mount this subdirectory directly into the
// controller. An existing private directory is reused with all of its state.
func PrepareJournalVolume(volume string) error {
	if !filepath.IsAbs(volume) || filepath.Clean(volume) != volume || volume == "/" {
		return errJournal
	}
	const directoryFlags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_DIRECTORY
	parent, err := unix.Open(volume, directoryFlags, 0)
	if err != nil {
		return errJournal
	}
	defer unix.Close(parent)
	if err := unix.Mkdirat(parent, "journal", 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return errJournal
	}
	child, err := unix.Openat(parent, "journal", directoryFlags, 0)
	if err != nil {
		return errJournal
	}
	defer unix.Close(child)
	var stat unix.Stat_t
	if err := unix.Fstat(child, &stat); err != nil || stat.Mode&0777 != 0700 || int(stat.Uid) != os.Geteuid() {
		return errJournal
	}
	if unix.Fsync(child) != nil || unix.Fsync(parent) != nil {
		return errJournal
	}
	return nil
}

func lockDirectory(directory string) (*os.File, error) {
	dir, err := trustedfile.OpenDirectory(directory)
	if err != nil {
		return nil, errJournal
	}
	defer dir.Close()
	var stat unix.Stat_t
	if unix.Fstat(int(dir.Fd()), &stat) != nil || int(stat.Uid) != os.Geteuid() || stat.Mode&0777 != 0700 {
		return nil, errJournal
	}
	const name = ".controller.lock"
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, errJournal
	}
	if unix.Fstat(fd, &stat) != nil || int(stat.Uid) != os.Geteuid() || stat.Mode&unix.S_IFMT != unix.S_IFREG ||
		stat.Mode&0777 != 0600 || stat.Nlink != 1 || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		_ = unix.Close(fd)
		return nil, errJournal
	}
	return os.NewFile(uintptr(fd), name), nil
}
