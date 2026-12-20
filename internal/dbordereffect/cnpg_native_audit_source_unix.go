//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"crypto/sha256"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func readCNPGNativeAuditPrefix(path string, size int) ([]byte, error) {
	file, err := openCNPGNativeAuditFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || size <= 0 || info.Size() < int64(size) || info.Size() > cnpgWriterGuardMaxAuditFile {
		return nil, dborderowner.ErrUnavailable
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(file, raw); err != nil {
		clear(raw)
		return nil, dborderowner.ErrUnavailable
	}
	return raw, nil
}

func openCNPGNativeAuditFile(path string) (*os.File, error) {
	directory, err := trustedfile.OpenDirectory(filepath.Dir(path))
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	defer directory.Close()
	fd, err := unix.Openat(int(directory.Fd()), filepath.Base(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	file := os.NewFile(uintptr(fd), "iori-cnpg-audit")
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 ||
		(stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) || stat.Mode&(unix.S_ISUID|unix.S_ISGID|unix.S_ISVTX|0137) != 0 ||
		stat.Mode&0400 == 0 || stat.Size > cnpgWriterGuardMaxAuditFile {
		file.Close()
		return nil, dborderowner.ErrUnavailable
	}
	return file, nil
}

func cnpgAuditFileIdentity(file *os.File) ([sha256.Size]byte, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return [sha256.Size]byte{}, dborderowner.ErrUnavailable
	}
	data := binary.BigEndian.AppendUint64([]byte("iori/cnpg/audit/file/v1\x00"), uint64(stat.Dev))
	return sha256.Sum256(binary.BigEndian.AppendUint64(data, uint64(stat.Ino))), nil
}
