//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package trustedfile

import (
	"errors"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/sys/unix"
)

// OpenJournalVolume pins the owner-only journal child of a dedicated mounted
// volume. Kubernetes can give the mount root write access through fsGroup.
// Only the journal is available through the returned directory descriptor.
// Callers that also pin the volume owner pass the allowed Unix UIDs.
func OpenJournalVolume(path string, prepare bool, volumeOwners ...int) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || len(path) > 4096 {
		return nil, ErrUnsafe
	}
	parent, err := OpenDirectory(filepath.Dir(path))
	if err != nil {
		return nil, ErrUnsafe
	}
	defer parent.Close()
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Openat(int(parent.Fd()), filepath.Base(path), flags, 0)
	if err != nil {
		return nil, ErrUnsafe
	}
	volume := os.NewFile(uintptr(fd), "iori-journal-volume")
	defer volume.Close()
	var mount unix.Stat_t
	if unix.Fstat(fd, &mount) != nil || (len(volumeOwners) != 0 && !slices.Contains(volumeOwners, int(mount.Uid))) {
		return nil, ErrUnsafe
	}
	const journal = "journal"
	if prepare {
		if err := unix.Mkdirat(fd, journal, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, ErrUnsafe
		}
	}
	childFD, err := unix.Openat(fd, journal, flags, 0)
	if err != nil {
		return nil, ErrUnsafe
	}
	dir := os.NewFile(uintptr(childFD), "iori-journal")
	if CheckPrivateDirectory(dir) != nil || (prepare && (dir.Sync() != nil || volume.Sync() != nil)) {
		_ = dir.Close()
		return nil, ErrUnsafe
	}
	return dir, nil
}
