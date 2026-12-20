//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package trustedfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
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
	raw, err := readAt(directory, filepath.Base(absolute), limit, secret)
	if err != nil {
		return nil, ErrUnsafe
	}
	return raw, nil
}

func readAt(directory *os.File, name string, limit int, secret bool) ([]byte, error) {
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, os.ErrNotExist
	}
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
	return openDirectory(path, false)
}

func openDirectory(path string, create bool) (*os.File, error) {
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
		if create && errors.Is(err, unix.ENOENT) {
			if err := unix.Mkdirat(dir, part, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
				_ = unix.Close(dir)
				return nil, ErrUnsafe
			}
			next, err = unix.Openat(dir, part, directoryFlags, 0)
			if err == nil && unix.Fsync(dir) != nil {
				_ = unix.Close(next)
				err = ErrUnsafe
			}
		}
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

// WritePrivate атомарно публикует файл с правами 0600 в доверенном каталоге.
func WritePrivate(path string, raw []byte) error {
	return publishPrivate(path, raw, true)
}

// CreatePrivate durably publishes a private file in an existing trusted
// directory without replacing any entry.
// It synchronizes the directory even on ErrExists so a concurrent publication
// made through CreatePrivate can be checked immediately for the same record.
func CreatePrivate(path string, raw []byte) error {
	return publishPrivate(path, raw, false)
}

func publishPrivate(path string, raw []byte, replace bool) error {
	if !filepath.IsAbs(path) || path == "/" || filepath.Clean(path) != path || len(path) > 4096 {
		return ErrUnsafe
	}
	directory, err := openDirectory(filepath.Dir(path), replace)
	if err != nil {
		return ErrUnsafe
	}
	defer directory.Close()
	return publishPrivateAt(directory, filepath.Base(path), raw, replace)
}

func publishPrivateAt(directory *os.File, name string, raw []byte, replace bool) error {
	dirFD := int(directory.Fd())
	euid := os.Geteuid()
	var stat unix.Stat_t
	if unix.Fstat(dirFD, &stat) != nil || int(stat.Uid) != euid || stat.Mode&0022 != 0 {
		return ErrUnsafe
	}
	if replace {
		err := unix.Fstatat(dirFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			if stat.Mode&unix.S_IFMT != unix.S_IFREG || int(stat.Uid) != euid || stat.Mode&0022 != 0 || stat.Nlink != 1 {
				return ErrUnsafe
			}
		} else if !errors.Is(err, unix.ENOENT) {
			return ErrUnsafe
		}
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	stage := ".iori-" + hex.EncodeToString(nonce[:])
	fd, err := unix.Openat(dirFD, stage, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return ErrUnsafe
	}
	defer unix.Unlinkat(dirFD, stage, 0)
	file := os.NewFile(uintptr(fd), "iori-private-file")
	writeErr := file.Chmod(0600)
	if writeErr == nil {
		_, writeErr = file.Write(raw)
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		return ErrUnsafe
	}
	if replace {
		if unix.Renameat(dirFD, stage, dirFD, name) != nil || directory.Sync() != nil {
			return ErrUnsafe
		}
		return nil
	}
	// Expose only the synced file. A competing link cannot replace the winner.
	linkErr := linkPrivateAt(dirFD, stage, name)
	if unix.Unlinkat(dirFD, stage, 0) != nil || (linkErr != nil && !errors.Is(linkErr, unix.EEXIST)) || directory.Sync() != nil {
		return ErrUnsafe
	}
	if linkErr != nil {
		return ErrExists
	}
	return nil
}

func trustedMode(mode os.FileMode, owner, euid int, secret bool) bool {
	if secret {
		return owner == euid && (mode.Perm() == 0400 || mode.Perm() == 0600)
	}
	return (owner == 0 || owner == euid) && mode.Perm()&0022 == 0
}
