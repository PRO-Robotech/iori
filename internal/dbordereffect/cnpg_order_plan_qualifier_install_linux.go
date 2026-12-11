//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"errors"
	"io"
	"os"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func publishCNPGQualificationFile(directory *os.File, name string, raw []byte) error {
	at := int(directory.Fd())
	var parent unix.Stat_t
	if unix.Fstat(at, &parent) != nil || int(parent.Uid) != os.Geteuid() || parent.Mode&0022 != 0 {
		return dborderowner.ErrUnavailable
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	stage := ".cnpg-qualification-" + id.String()
	fd, err := unix.Openat(at, stage, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	defer func() { _ = unix.Unlinkat(at, stage, 0) }()
	file := os.NewFile(uintptr(fd), "cnpg-qualification")
	_, err = file.Write(raw)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return dborderowner.ErrUnavailable
	}
	if err := unix.Linkat(at, stage, at, name, 0); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return dborderowner.ErrUnavailable
		}
		if err := compareCNPGQualificationFile(at, name, raw); err != nil {
			return err
		}
	}
	if err := directory.Sync(); err != nil {
		return dborderowner.ErrUnavailable
	}
	return nil
}

func compareCNPGQualificationFile(directory int, name string, raw []byte) error {
	fd, err := unix.Openat(directory, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return dborderowner.ErrConflict
	}
	file := os.NewFile(uintptr(fd), "cnpg-existing-qualification")
	defer file.Close()
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || int(stat.Uid) != os.Geteuid() ||
		stat.Mode&0022 != 0 || stat.Size != int64(len(raw)) {
		return dborderowner.ErrConflict
	}
	previous, err := io.ReadAll(io.LimitReader(file, int64(len(raw))+1))
	if err != nil || !bytes.Equal(previous, raw) {
		return dborderowner.ErrConflict
	}
	return nil
}
