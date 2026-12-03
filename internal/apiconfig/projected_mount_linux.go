// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import "golang.org/x/sys/unix"

func readOnlyProjectionMount(ancestor, directory int) bool {
	var filesystem unix.Statfs_t
	if unix.Fstatfs(directory, &filesystem) != nil || filesystem.Flags&unix.ST_RDONLY == 0 {
		return false
	}
	var ancestorStat, directoryStat unix.Statx_t
	const lookup = unix.AT_EMPTY_PATH
	const fields = unix.STATX_MNT_ID
	return unix.Statx(ancestor, "", lookup, fields, &ancestorStat) == nil &&
		unix.Statx(directory, "", lookup, fields, &directoryStat) == nil &&
		ancestorStat.Mask&fields != 0 && directoryStat.Mask&fields != 0 &&
		ancestorStat.Mnt_id != directoryStat.Mnt_id
}
