//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// PrepareOpenBaoAudit runs in the existing hook installer before the stock
// server opens its configured audit sink. Only the dedicated audit claim is
// visible to this step. Never create, chmod, read or replace an existing log.
func PrepareOpenBaoAudit() error {
	return prepareOpenBaoAuditVolume(databaseBindingAuditMount)
}

func prepareOpenBaoAuditVolume(mount string) error {
	invalid := errors.New("OpenBao needs a private audit directory and an owner-only journal on its audit claim")
	const flags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_DIRECTORY | unix.O_NOFOLLOW
	root, err := unix.Open(mount, flags, 0)
	if err != nil {
		return invalid
	}
	defer unix.Close(root)
	if err := unix.Mkdirat(root, databaseBindingAuditDir, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return invalid
	}
	dir, err := unix.Openat(root, databaseBindingAuditDir, flags, 0)
	if err != nil {
		return invalid
	}
	defer unix.Close(dir)
	var st unix.Stat_t
	// A PVC using fsGroup may propagate the setgid bit to a new directory.
	if unix.Fstat(dir, &st) != nil || int(st.Uid) != os.Geteuid() || st.Mode&05777 != 0700 {
		return invalid
	}
	err = unix.Fstatat(dir, databaseBindingAuditName, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 ||
		st.Nlink != 1 || int(st.Uid) != os.Geteuid() {
		return invalid
	}
	return nil
}
