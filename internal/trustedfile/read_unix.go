//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package trustedfile

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Read opens a bounded file through trusted, non-symlink directory descriptors.
// A secret needs owner-only access; public configuration may also be root-owned.
func Read(path string, limit int, secret bool) ([]byte, error) {
	absolute, err := filepath.Abs(path)
	if err != nil || absolute == "/" || len(absolute) > 4096 {
		return nil, ErrUnsafe
	}
	directory, err := OpenDirectory(filepath.Dir(absolute))
	if err != nil {
		return nil, ErrUnsafe
	}
	defer directory.Close()
	fd, err := unix.Openat(int(directory.Fd()), filepath.Base(absolute), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrUnsafe
	}
	file := os.NewFile(uintptr(fd), "iori-credential")
	defer file.Close()

	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > int64(limit) {
		return nil, ErrUnsafe
	}
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || !trustedMode(info.Mode(), int(stat.Uid), os.Geteuid(), secret) {
		return nil, ErrUnsafe
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(raw) > limit {
		clear(raw)
		return nil, ErrUnsafe
	}
	return raw, nil
}

// OpenDirectory returns a pinned descriptor without following links or traversing
// directories that can be replaced by an untrusted local user.
func OpenDirectory(path string) (*os.File, error) {
	absolute, err := filepath.Abs(path)
	if err != nil || len(absolute) > 4096 {
		return nil, ErrUnsafe
	}
	const directoryFlags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_DIRECTORY
	dir, err := unix.Open("/", directoryFlags, 0)
	if err != nil {
		return nil, ErrUnsafe
	}
	euid := os.Geteuid()
	for part := range strings.SplitSeq(strings.TrimPrefix(absolute, "/"), "/") {
		if part == "" {
			break
		}
		next, err := unix.Openat(dir, part, directoryFlags, 0)
		_ = unix.Close(dir)
		if err != nil {
			return nil, ErrUnsafe
		}
		dir = next
		var stat unix.Stat_t
		if err := unix.Fstat(dir, &stat); err != nil ||
			(int(stat.Uid) != euid && stat.Uid != 0) ||
			(stat.Mode&0022 != 0 && (stat.Uid != 0 || stat.Mode&unix.S_ISVTX == 0)) {
			_ = unix.Close(dir)
			return nil, ErrUnsafe
		}
	}
	return os.NewFile(uintptr(dir), "iori-trusted-directory"), nil
}

func trustedMode(mode os.FileMode, owner, euid int, secret bool) bool {
	if secret {
		return owner == euid && (mode.Perm() == 0400 || mode.Perm() == 0600)
	}
	return (owner == 0 || owner == euid) && mode.Perm()&0022 == 0
}
