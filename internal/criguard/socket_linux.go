// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

var ErrConfiguration = errors.New("invalid private CRI guard configuration")

// ListenUnix accepts the installed kubelet UID on a new private listener.
// In this profile kubelet, the CRI guard and containerd use the same trusted
// host UID. Workload UIDs have no access to either socket directory.
func ListenUnix(path string, clientUID uint32) (net.Listener, error) {
	if !socketPath(path) || clientUID != uint32(os.Geteuid()) {
		return nil, ErrConfiguration
	}
	dir, err := privateDirectory(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return &uidListener{UnixListener: listener, uid: clientUID}, nil
}

type uidListener struct {
	*net.UnixListener
	uid uint32
}

func (l *uidListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		raw, err := conn.SyscallConn()
		if err == nil {
			var peer *unix.Ucred
			var peerErr error
			err = raw.Control(func(fd uintptr) {
				peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
			})
			if err == nil && peerErr == nil && peer != nil && peer.Pid > 0 && peer.Uid == l.uid {
				return conn, nil
			}
		}
		_ = conn.Close()
	}
}

func socketPath(path string) bool {
	return filepath.IsAbs(path) && path != "/" && filepath.Clean(path) == path && len(path) <= 107 &&
		!strings.ContainsAny(path, "\x00\r\n")
}

func privateDirectory(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || path == "/" || filepath.Clean(path) != path {
		return nil, ErrConfiguration
	}
	dir, err := trustedfile.OpenDirectory(path)
	if err != nil {
		return nil, ErrConfiguration
	}
	var stat unix.Stat_t
	if unix.Fstat(int(dir.Fd()), &stat) != nil || stat.Mode != unix.S_IFDIR|0700 || stat.Uid != uint32(os.Geteuid()) {
		_ = dir.Close()
		return nil, ErrConfiguration
	}
	return dir, nil
}

func lockPrivateBackend(path string, peerUID uint32) (*os.File, error) {
	if !socketPath(path) || peerUID != uint32(os.Geteuid()) {
		return nil, ErrConfiguration
	}
	dir, err := privateDirectory(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	if unix.Fstatat(int(dir.Fd()), filepath.Base(path), &stat, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		stat.Mode&unix.S_IFMT != unix.S_IFSOCK || stat.Uid != peerUID {
		_ = dir.Close()
		return nil, ErrConfiguration
	}
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = dir.Close()
		return nil, ErrEpochRetired
	}
	return dir, nil
}
