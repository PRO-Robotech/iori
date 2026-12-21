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

	"golang.org/x/sys/unix"
)

type socketProfile struct {
	apiUID  uint32
	groupID uint32
}

func nodeSocketProfile(apiUID, groupID uint32) (socketProfile, error) {
	// Linux reserves (uid_t)-1 and (gid_t)-1.
	if apiUID == 0 || groupID == 0 || apiUID == ^uint32(0) || groupID == ^uint32(0) {
		return socketProfile{}, fmt.Errorf("%w: node socket requires a non-root API UID and a dedicated GID", ErrConfiguration)
	}
	return socketProfile{apiUID: apiUID, groupID: groupID}, nil
}

func (p socketProfile) node() bool { return p.groupID != 0 }

func (p socketProfile) configError(detail string) error {
	if !p.node() {
		return ErrConfiguration
	}
	return fmt.Errorf("%w: %s", ErrConfiguration, detail)
}

func (p socketProfile) requireProcess(uid uint32) error {
	if uint32(os.Geteuid()) != uid || uint32(os.Getegid()) != p.groupID {
		return fmt.Errorf("%w: node socket requires effective UID %d and GID %d", ErrConfiguration, uid, p.groupID)
	}
	return nil
}

func (p socketProfile) owns(uid, gid uint32) bool {
	return uid == p.apiUID && (!p.node() || gid == p.groupID)
}

func (p socketProfile) socketMode() os.FileMode {
	if p.node() {
		return 0660
	}
	return 0600
}

func validPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Dir(path) != "/" && filepath.Clean(path) == path &&
		len(path) <= 107 && !strings.ContainsAny(path, "\x00\r\n")
}

// openDirectory walks from the root without following symlinks. Only the API
// creates the final directory, inside the existing shared volume mount.
func (p socketProfile) openDirectory(path string, create bool) (*os.File, error) {
	const flags = syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_DIRECTORY | syscall.O_NOFOLLOW
	fd, err := syscall.Open("/", flags, 0)
	if err != nil {
		return nil, err
	}
	dirs := strings.Split(strings.TrimPrefix(filepath.Dir(path), "/"), "/")
	for i, name := range dirs {
		next, err := syscall.Openat(fd, name, flags, 0)
		if errors.Is(err, syscall.ENOENT) && create && i == len(dirs)-1 {
			if p.node() {
				err = p.createNodeDirectory(fd, name)
			} else {
				err = syscall.Mkdirat(fd, name, 0700)
			}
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
	mode, expected := stat.Mode, uint32(syscall.S_IFDIR|0750)
	if !p.node() {
		// A private subdirectory can inherit setgid from its Kubernetes volume.
		mode, expected = mode&^syscall.S_ISGID, syscall.S_IFDIR|0700
	}
	if !p.owns(stat.Uid, stat.Gid) || mode != expected {
		_ = syscall.Close(fd)
		return nil, p.configError("unexpected socket directory ownership or mode")
	}
	return os.NewFile(uintptr(fd), filepath.Dir(path)), nil
}

func (p socketProfile) createNodeDirectory(parent int, name string) error {
	// Publish the directory only after removing inherited setgid and applying
	// the exact access mode, so a worker can validate it during API startup.
	stage, err := os.MkdirTemp(fmt.Sprintf("/proc/self/fd/%d", parent), ".iori-node-")
	if err != nil {
		return err
	}
	fd, err := unix.Open(stage, unix.O_PATH|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return err
	}
	stageName := filepath.Base(stage)
	defer func() {
		var current unix.Stat_t
		if stageName != "" && unix.Fstatat(parent, stageName, &current, unix.AT_SYMLINK_NOFOLLOW) == nil &&
			stat.Dev == current.Dev && stat.Ino == current.Ino {
			_ = unix.Unlinkat(parent, stageName, unix.AT_REMOVEDIR)
		}
	}()
	if !p.owns(stat.Uid, stat.Gid) {
		return fmt.Errorf("%w: node socket volume sets an unexpected directory owner or group", ErrConfiguration)
	}
	if err := os.Chmod(fmt.Sprintf("/proc/self/fd/%d", fd), 0750); err != nil {
		return err
	}
	if err := unix.Renameat2(parent, stageName, parent, name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	stageName = ""
	return nil
}

func socketAddress(dir *os.File, path string) string {
	return fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), filepath.Base(path))
}

func (p socketProfile) ownedSocket(path string, checkMode bool) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !p.owns(stat.Uid, stat.Gid) || info.Mode()&os.ModeType != os.ModeSocket ||
		(checkMode && info.Mode() != os.ModeSocket|p.socketMode()) {
		return nil, p.configError("unexpected socket ownership, type or mode")
	}
	return info, nil
}

func (p socketProfile) unlinkSocket(path string, expected os.FileInfo) error {
	info, err := p.ownedSocket(path, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !os.SameFile(expected, info) {
		return p.configError("socket file changed before cleanup")
	}
	return os.Remove(path)
}

func (p socketProfile) clearStaleSocket(ctx context.Context, path string, checkMode bool) error {
	info, err := p.ownedSocket(path, checkMode)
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
		return p.configError("another listener is active at the socket path")
	}
	if !errors.Is(err, syscall.ECONNREFUSED) || probe.Err() != nil {
		return err
	}
	return p.unlinkSocket(path, info)
}

func (p socketProfile) bindSocket(ctx context.Context, dir *os.File, address string) (*net.UnixListener, os.FileInfo, error) {
	if err := p.clearStaleSocket(ctx, address, p.node()); err != nil {
		return nil, nil, err
	}
	boundAddress := address
	if p.node() {
		// The directory lock serializes staging and stale-socket cleanup.
		stage := ".iori-node.pending"
		if filepath.Base(address) == stage {
			stage += "~"
		}
		boundAddress = socketAddress(dir, stage)
		if err := p.clearStaleSocket(ctx, boundAddress, false); err != nil {
			return nil, nil, err
		}
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: boundAddress, Net: "unix"})
	if err != nil {
		return nil, nil, err
	}
	listener.SetUnlinkOnClose(false)
	socket, err := p.ownedSocket(boundAddress, false)
	if err != nil {
		_ = listener.Close()
		return nil, nil, err
	}
	ready := false
	defer func() {
		if !ready {
			_ = listener.Close()
			_ = p.unlinkSocket(boundAddress, socket)
		}
	}()
	if err := os.Chmod(boundAddress, p.socketMode()); err != nil {
		return nil, nil, err
	}
	if p.node() {
		prepared, err := p.ownedSocket(boundAddress, true)
		if err != nil {
			return nil, nil, err
		}
		if !os.SameFile(socket, prepared) {
			return nil, nil, fmt.Errorf("%w: socket file changed before publication", ErrConfiguration)
		}
		// Publish only the fully configured socket at the worker's address.
		fd := int(dir.Fd())
		err = unix.Renameat2(fd, filepath.Base(boundAddress), fd, filepath.Base(address), unix.RENAME_NOREPLACE)
		if err != nil {
			if errors.Is(err, syscall.EEXIST) {
				return nil, nil, fmt.Errorf("%w: socket file appeared before publication", ErrConfiguration)
			}
			return nil, nil, fmt.Errorf("publish node socket: %w", err)
		}
	}
	ready = true
	return listener, socket, nil
}

func (p socketProfile) peerMatches(conn *net.UnixConn, uid uint32) bool {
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
	return err == nil && peerErr == nil && peer != nil && peer.Uid == uid && (!p.node() || peer.Gid == p.groupID)
}

func dial(ctx context.Context, path string) (*net.UnixConn, error) {
	return (socketProfile{apiUID: uint32(os.Geteuid())}).dial(ctx, path)
}

func (p socketProfile) dial(ctx context.Context, path string) (*net.UnixConn, error) {
	dir, err := p.openDirectory(path, false)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	address := socketAddress(dir, path)
	if len(address) > 107 {
		return nil, ErrConfiguration
	}
	info, err := p.ownedSocket(address, true)
	if err != nil {
		return nil, err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", address)
	if err != nil {
		return nil, err
	}
	peer, ok := conn.(*net.UnixConn)
	if !ok || !p.peerMatches(peer, p.apiUID) {
		_ = conn.Close()
		return nil, p.configError("unexpected API socket peer credentials")
	}
	if p.node() {
		current, err := p.ownedSocket(address, true)
		if err != nil || !os.SameFile(info, current) {
			_ = conn.Close()
			if err != nil {
				return nil, err
			}
			return nil, ErrUnavailable
		}
	}
	return peer, nil
}

func nodePathError(err error) error {
	switch {
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EROFS),
		errors.Is(err, syscall.ENOTDIR), errors.Is(err, syscall.ELOOP):
		return fmt.Errorf("%w: node socket path: %w", ErrConfiguration, err)
	default:
		return err
	}
}
