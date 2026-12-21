// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controlpull

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func validPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Dir(path) != "/" && filepath.Clean(path) == path &&
		len(path) <= 107 && !strings.ContainsAny(path, "\x00\r\n")
}

// openDirectory walks from the root without following symlinks. Only the API
// creates the final directory, inside the existing shared volume mount.
func openDirectory(path string, create bool) (*os.File, error) {
	const flags = syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_DIRECTORY | syscall.O_NOFOLLOW
	fd, err := syscall.Open("/", flags, 0)
	if err != nil {
		return nil, err
	}
	dirs := strings.Split(strings.TrimPrefix(filepath.Dir(path), "/"), "/")
	for i, name := range dirs {
		next, err := syscall.Openat(fd, name, flags, 0)
		if errors.Is(err, syscall.ENOENT) && create && i == len(dirs)-1 {
			err = syscall.Mkdirat(fd, name, 0700)
			if err == nil || errors.Is(err, syscall.EEXIST) {
				next, err = syscall.Openat(fd, name, flags, 0)
			}
		}
		_ = syscall.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
	}
	var stat syscall.Stat_t
	if err := syscall.Fstat(fd, &stat); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	// Kubernetes can set the setgid bit on the volume, which the private
	// subdirectory inherits independently of its access permissions.
	if stat.Uid != uint32(os.Geteuid()) || stat.Mode&^syscall.S_ISGID != syscall.S_IFDIR|0700 {
		_ = syscall.Close(fd)
		return nil, ErrConfiguration
	}
	return os.NewFile(uintptr(fd), filepath.Dir(path)), nil
}

func socketAddress(dir *os.File, path string) string {
	return fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), filepath.Base(path))
}

func ownedSocket(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || info.Mode()&os.ModeType != os.ModeSocket {
		return nil, ErrConfiguration
	}
	return info, nil
}

func unlinkSocket(path string, expected os.FileInfo) error {
	info, err := ownedSocket(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !os.SameFile(expected, info) {
		return ErrConfiguration
	}
	return os.Remove(path)
}

func clearStaleSocket(ctx context.Context, path string) error {
	info, err := ownedSocket(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	probe, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(probe, "unix", path)
	if err == nil {
		_ = conn.Close()
		return ErrConfiguration
	}
	if !errors.Is(err, syscall.ECONNREFUSED) || probe.Err() != nil {
		return err
	}
	return unlinkSocket(path, info)
}

func sameUser(conn *net.UnixConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var peer *syscall.Ucred
	var peerErr error
	err = raw.Control(func(fd uintptr) {
		peer, peerErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	// The peer PID can be zero across the containers' PID namespaces.
	return err == nil && peerErr == nil && peer != nil && peer.Uid == uint32(os.Geteuid())
}

func dial(ctx context.Context, path string) (*net.UnixConn, error) {
	dir, err := openDirectory(path, false)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	address := socketAddress(dir, path)
	if len(address) > 107 {
		return nil, ErrConfiguration
	}
	info, err := ownedSocket(address)
	if err != nil {
		return nil, err
	}
	if info.Mode() != os.ModeSocket|0600 {
		return nil, ErrConfiguration
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", address)
	if err != nil {
		return nil, err
	}
	unix, ok := conn.(*net.UnixConn)
	if !ok || !sameUser(unix) {
		_ = conn.Close()
		return nil, ErrConfiguration
	}
	return unix, nil
}
