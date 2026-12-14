//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

var projectedGeneration = regexp.MustCompile(`^\.\.[0-9]{4}(_[0-9]{2}){5}\.[0-9]+$`)

// readProjected accepts a flat Kubernetes AtomicWriter mount. Resolve only
// its expected links and open the actual file under a pinned generation
// descriptor. No open follows a symlink.
func readProjected(path string, limit int, secret bool) ([]byte, error) {
	return readProjectedMaterial(path, limit, secret, false)
}

func readProjectedKubernetesToken(path string, limit int) ([]byte, error) {
	return readProjectedMaterial(path, limit, true, true)
}

func readProjectedMaterial(path string, limit int, secret, kubeToken bool) ([]byte, error) {
	name := filepath.Base(path)
	if strings.HasPrefix(name, "..") {
		return nil, trustedfile.ErrUnsafe
	}
	mount := filepath.Dir(path)
	if mount == "/" {
		return nil, trustedfile.ErrUnsafe
	}
	directory, err := trustedfile.OpenDirectory(filepath.Dir(mount))
	if err != nil {
		return nil, trustedfile.ErrUnsafe
	}
	defer directory.Close()
	const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	ancestor := int(directory.Fd())
	parent, err := unix.Openat(ancestor, filepath.Base(mount), dirFlags, 0)
	if err != nil {
		return nil, trustedfile.ErrUnsafe
	}
	defer unix.Close(parent)
	var stat unix.Stat_t
	if unix.Fstat(parent, &stat) != nil || (stat.Uid != 0 && int(stat.Uid) != os.Geteuid()) {
		return nil, trustedfile.ErrUnsafe
	}
	// Kubernetes can expose mode 0777 on the directory of a read-only
	// volume mount. Accept that mode only at a verified mount boundary.
	if (stat.Mode&0022 != 0 && !readOnlyProjectionMount(ancestor, parent)) ||
		readLink(parent, name) != "..data/"+name {
		return nil, trustedfile.ErrUnsafe
	}
	generation := readLink(parent, "..data")
	if !projectedGeneration.MatchString(generation) {
		return nil, trustedfile.ErrUnsafe
	}
	dir, err := unix.Openat(parent, generation, dirFlags, 0)
	if err != nil {
		return nil, trustedfile.ErrUnsafe
	}
	defer unix.Close(dir)
	if !trustedProjectedDirectory(dir) {
		return nil, trustedfile.ErrUnsafe
	}
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, trustedfile.ErrUnsafe
	}
	file := os.NewFile(uintptr(fd), "iori-projected-material")
	defer file.Close()
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Size > int64(limit) {
		return nil, trustedfile.ErrUnsafe
	}
	if !trustedProjectedFile(stat, secret) && !(kubeToken && trustedProjectedTokenMode(stat, os.Geteuid(), os.Getegid()) &&
		readOnlyProjectionMount(ancestor, parent)) {
		return nil, trustedfile.ErrUnsafe
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(raw) > limit {
		clear(raw)
		return nil, trustedfile.ErrUnsafe
	}
	return raw, nil
}

func readLink(dir int, name string) string {
	var link [4096]byte
	n, err := unix.Readlinkat(dir, name, link[:])
	if err != nil || n == len(link) {
		return ""
	}
	return string(link[:n])
}

func trustedProjectedDirectory(fd int) bool {
	var stat unix.Stat_t
	return unix.Fstat(fd, &stat) == nil && (stat.Uid == 0 || int(stat.Uid) == os.Geteuid()) && stat.Mode&0022 == 0
}

func trustedProjectedFile(stat unix.Stat_t, secret bool) bool {
	if stat.Uid != 0 && int(stat.Uid) != os.Geteuid() {
		return false
	}
	if !secret {
		return stat.Mode&0022 == 0
	}
	mode := stat.Mode & 0777
	// Kubelet adds group-read access for an operator-configured fsGroup.
	// Openat above still enforces that the process may read the file.
	return mode == 0400 || mode == 0600 || (stat.Uid == 0 && (mode == 0440 || mode == 0640))
}

// Kubelet may change ownership of its projected token to the pod UID and
// fsGroup. The caller permits this form only across a readonly mount boundary.
func trustedProjectedTokenMode(stat unix.Stat_t, uid, gid int) bool {
	return uid > 0 && gid > 0 && int(stat.Uid) == uid && int(stat.Gid) == gid && stat.Mode&07777 == 0640
}
