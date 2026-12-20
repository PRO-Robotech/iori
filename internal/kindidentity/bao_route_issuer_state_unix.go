//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

// OpenManagedHTTPSIssuerJournal pins the private journal for the lifetime of
// the issuer. A mounted PVC can have a writable root for the Pod's fsGroup.
// Only the verified journal child may hold locks and receipts.
func OpenManagedHTTPSIssuerJournal(directory, volume string, prepare bool) (*ManagedHTTPSIssuerJournal, error) {
	if volume != "" {
		if directory != "" || !routeIssuerAbsolutePath(volume) {
			return nil, errRouteIssuerState
		}
		dir, err := trustedfile.OpenJournalVolume(volume, prepare, 0, os.Geteuid())
		if err != nil {
			return nil, errRouteIssuerState
		}
		return &ManagedHTTPSIssuerJournal{directory: dir}, nil
	}
	if !routeIssuerAbsolutePath(directory) {
		return nil, errRouteIssuerState
	}
	dir, err := trustedfile.OpenDirectory(directory)
	if err != nil {
		return nil, errRouteIssuerState
	}
	if trustedfile.CheckPrivateDirectory(dir) != nil || (prepare && dir.Sync() != nil) {
		_ = dir.Close()
		return nil, errRouteIssuerState
	}
	return &ManagedHTTPSIssuerJournal{directory: dir}, nil
}

func lockManagedHTTPSIssuerState(journal *ManagedHTTPSIssuerJournal, name string) (func(), error) {
	fd, err := openManagedHTTPSIssuerLock(journal, name, unix.O_RDWR|unix.O_CREAT)
	if err != nil {
		return nil, err
	}
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		_ = unix.Close(fd)
		return nil, errRouteIssuerState
	}
	return func() { _ = unix.Close(fd) }, nil
}

func openManagedHTTPSIssuerLock(journal *ManagedHTTPSIssuerJournal, name string, flags int) (int, error) {
	if journal == nil || trustedfile.CheckPrivateDirectory(journal.directory) != nil || filepath.Base(name) != name {
		return -1, errRouteIssuerState
	}
	directory := journal.directory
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
