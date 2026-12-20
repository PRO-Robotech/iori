// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func openOpenBaoAuditJournalMount() (*os.File, error) {
	if os.Geteuid() == 0 {
		return nil, dborderowner.ErrUnavailable
	}
	parent, err := trustedfile.OpenDirectory(filepath.Dir(OpenBaoAuditJournalMount))
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	defer parent.Close()
	return openOpenBaoAuditJournalAt(int(parent.Fd()), filepath.Base(OpenBaoAuditJournalMount))
}

func openOpenBaoAuditJournalAt(parent int, name string) (*os.File, error) {
	const flags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_DIRECTORY | unix.O_NOFOLLOW
	mount, err := unix.Openat(parent, name, flags, 0)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	defer unix.Close(mount)
	var fs unix.Statfs_t
	parentID, mountID := openBaoAuditMountID(parent), openBaoAuditMountID(mount)
	if parentID == 0 || mountID == 0 || mountID == parentID || unix.Fstatfs(mount, &fs) != nil || fs.Flags&unix.ST_RDONLY == 0 {
		return nil, dborderowner.ErrUnavailable
	}
	private, err := unix.Openat(mount, OpenBaoAuditJournalDir, flags, 0)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	defer unix.Close(private)
	var st unix.Stat_t
	if openBaoAuditMountID(private) != mountID || unix.Fstat(private, &st) != nil ||
		st.Uid != uint32(os.Geteuid()) || st.Mode&05777 != 0700 {
		return nil, dborderowner.ErrUnavailable
	}
	file, err := openOpenBaoNativeAuditFileAt(private, OpenBaoAuditJournalName, true)
	if err != nil {
		return nil, err
	}
	if openBaoAuditMountID(int(file.Fd())) != mountID {
		_ = file.Close()
		return nil, dborderowner.ErrUnavailable
	}
	return file, nil
}

func openBaoAuditMountID(fd int) uint64 {
	var st unix.Statx_t
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &st) != nil || st.Mask&unix.STATX_MNT_ID == 0 {
		return 0
	}
	return st.Mnt_id
}
