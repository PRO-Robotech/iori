//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"errors"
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
		if directory != "" {
			return nil, errRouteIssuerState
		}
		return openManagedHTTPSIssuerVolume(volume, prepare)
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

func openManagedHTTPSIssuerVolume(path string, prepare bool) (*ManagedHTTPSIssuerJournal, error) {
	if !routeIssuerAbsolutePath(path) {
		return nil, errRouteIssuerState
	}
	parent, err := trustedfile.OpenDirectory(filepath.Dir(path))
	if err != nil {
		return nil, errRouteIssuerState
	}
	defer parent.Close()
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Openat(int(parent.Fd()), filepath.Base(path), flags, 0)
	if err != nil {
		return nil, errRouteIssuerState
	}
	volume := os.NewFile(uintptr(fd), "managed HTTPS issuer volume")
	defer volume.Close()
	var mount unix.Stat_t
	if unix.Fstat(fd, &mount) != nil || (mount.Uid != 0 && int(mount.Uid) != os.Geteuid()) {
		return nil, errRouteIssuerState
	}
	// This fixed name is also the on-disk layout of the former subPath mount.
	const journal = "journal"
	if prepare {
		if err := unix.Mkdirat(fd, journal, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, errRouteIssuerState
		}
	}
	childFD, err := unix.Openat(fd, journal, flags, 0)
	if err != nil {
		return nil, errRouteIssuerState
	}
	dir := os.NewFile(uintptr(childFD), "managed HTTPS issuer journal")
	if trustedfile.CheckPrivateDirectory(dir) != nil || (prepare && (dir.Sync() != nil || volume.Sync() != nil)) {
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
