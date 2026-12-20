// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

// Only this public policy can be owned by the account that unpacked Kind.
// Never pass the bytes to a parser. Verify the release pin on every sample
// using the same descriptor whose mount, type and permissions were checked.
func verifyCNPGKindPolicyMount() bool {
	dir, err := trustedfile.OpenDirectory(filepath.Dir(cnpgKindAuditPolicyFile))
	if err != nil {
		return false
	}
	defer dir.Close()
	parent := int(dir.Fd())
	fd, err := unix.Openat(parent, filepath.Base(cnpgKindAuditPolicyFile),
		unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), "cnpg-audit-policy")
	defer f.Close()
	return verifyCNPGKindPolicyFile(f, readOnlyProjectionMount(parent, fd))
}

func verifyCNPGKindPolicyFile(f *os.File, readOnlyMount bool) bool {
	const limit = 8192
	var st unix.Stat_t
	if !readOnlyMount || unix.Fstat(int(f.Fd()), &st) != nil ||
		st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 ||
		st.Mode&07133 != 0 || st.Mode&0400 == 0 || st.Size <= 0 || st.Size > limit {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(f, limit+1))
	return err == nil && int64(len(body)) == st.Size && sha256.Sum256(body) == cnpgAuditSHA256(cnpgKindAuditPolicyDigest)
}
