// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controlpull

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestNodeSocketRejectsInvalidConfiguration(t *testing.T) {
	path := testPath(t)
	handle := func(context.Context, []byte, Confirm) ([]byte, error) { return nil, nil }
	for _, ids := range [][2]uint32{{0, 1}, {1, 0}, {^uint32(0), 1}, {1, ^uint32(0)}} {
		if _, err := ListenNode(t.Context(), path, ids[0], ids[1]); !errors.Is(err, ErrConfiguration) {
			t.Fatalf("ListenNode accepted UID/GID %v: %v", ids, err)
		}
		if err := RunNode(t.Context(), path, ids[0], ids[1], 1, handle); !errors.Is(err, ErrConfiguration) {
			t.Fatalf("RunNode accepted UID/GID %v: %v", ids, err)
		}
	}

	uid := uint32(os.Geteuid()) + 1
	gid := uint32(os.Getegid()) + 1
	if _, err := ListenNode(t.Context(), path, uid, gid); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("ListenNode accepted different process credentials: %v", err)
	}
	if err := RunNode(t.Context(), path, uid, gid, 1, handle); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("RunNode accepted different process credentials: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid configuration touched the socket directory: %v", err)
	}
}

func TestNodeSocketFilesAndPeerBoundary(t *testing.T) {
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	if uid == 0 || gid == 0 {
		t.Skip("the API side of the node socket requires non-root UID and GID")
	}
	path := testPath(t)
	// Model a volume on which Kubernetes inherited setgid for new directories.
	if err := os.Chmod(filepath.Dir(filepath.Dir(path)), os.ModeSetgid|0700); err != nil {
		t.Fatal(err)
	}
	q, err := ListenNode(t.Context(), path, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	for name, mode := range map[string]os.FileMode{filepath.Dir(path): os.ModeDir | 0750, path: os.ModeSocket | 0660} {
		info, err := os.Lstat(name)
		if err != nil {
			t.Fatal(err)
		}
		stat := info.Sys().(*syscall.Stat_t)
		if info.Mode() != mode || stat.Uid != uid || stat.Gid != gid {
			t.Fatalf("%s has mode %s and owner %d:%d", name, info.Mode(), stat.Uid, stat.Gid)
		}
	}
	if _, err := Listen(t.Context(), path); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("private listener accepted the node socket directory: %v", err)
	}
	if _, err := dial(t.Context(), path); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("private worker accepted the node socket directory: %v", err)
	}
	wrongGroup := socketProfile{apiUID: uid, groupID: gid + 1}
	if _, err := wrongGroup.dial(t.Context(), path); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("node worker accepted an unexpected directory GID: %v", err)
	}
	if _, err := wrongGroup.ownedSocket(path, true); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("node worker accepted an unexpected socket GID: %v", err)
	}

	profile := socketProfile{apiUID: uid, groupID: gid}
	conn, err := profile.dial(t.Context(), path)
	if err != nil {
		t.Fatalf("node worker rejected valid API credentials: %v", err)
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := conn.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("node listener did not reject a same-group peer with the API UID: %v", err)
	}

	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("node socket remained after Close: %v", err)
	}
}

func TestNodeSocketPreservesIncompatibleSocket(t *testing.T) {
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	if uid == 0 || gid == 0 {
		t.Skip("the API side of the node socket requires non-root UID and GID")
	}
	path := testPath(t)
	q, err := ListenNode(t.Context(), path, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ListenNode(t.Context(), path, uid, gid); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("ListenNode accepted a stale socket with private permissions: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	profile := socketProfile{apiUID: uid, groupID: gid}
	handle := func(context.Context, []byte, Confirm) ([]byte, error) { return nil, nil }
	if err := profile.run(ctx, path, 2, handle); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("node worker did not report an incompatible profile: %v", err)
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("incompatible socket changed: %v", err)
	}
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	restarted, err := ListenNode(t.Context(), path, uid, gid)
	if err != nil {
		t.Fatalf("valid stale node socket prevented restart: %v", err)
	}
	if err := restarted.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestNodeSocketPeerRequiresExactGroup(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fds[1])
	file := os.NewFile(uintptr(fds[0]), "test-peer")
	peer, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	conn := peer.(*net.UnixConn)
	if !(socketProfile{apiUID: uid}).peerMatches(conn, uid) {
		t.Fatal("the private profile rejected the same UID")
	}
	if (socketProfile{apiUID: uid}).peerMatches(conn, uid+1) {
		t.Fatal("the private profile accepted a different UID")
	}
	if (socketProfile{apiUID: uid, groupID: gid + 1}).peerMatches(conn, uid) {
		t.Fatal("the node profile accepted the right UID with a different GID")
	}
	if gid != 0 && !(socketProfile{apiUID: uid, groupID: gid}).peerMatches(conn, uid) {
		t.Fatal("the node profile rejected matching UID and GID")
	}
}
