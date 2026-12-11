//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliintent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const (
	privatePrefix = ".iori-intent-"
	vaultKeyName  = privatePrefix + "vault-key-v1"
)

type journalFile struct {
	dir   *os.File
	lock  *os.File
	name  string
	key   string
	stage string
}

func lockJournal(ctx context.Context, path string, key string) (*journalFile, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	var dir *os.File
	var err error
	switch {
	case path == "" && key != "":
		dir, path, err = defaultLocation()
	case path == "":
		return nil, "", ErrNotFound
	default:
		path, err = filepath.Abs(path)
		if err != nil || !validAbsolutePath(path) {
			return nil, "", ErrUnsafeFile
		}
		dir, err = trustedfile.OpenDirectory(filepath.Dir(path))
		if err != nil {
			return nil, "", ErrUnsafeFile
		}
		if !trustedDirectory(dir, false) {
			_ = dir.Close()
			return nil, "", ErrUnsafeFile
		}
	}
	if err != nil {
		return nil, "", err
	}
	name := filepath.Base(path)
	if name == string(filepath.Separator) || strings.HasPrefix(strings.ToLower(name), privatePrefix) {
		_ = dir.Close()
		return nil, "", ErrUnsafeFile
	}
	if key == "" {
		// A filename can have aliases on filesystems that fold case or Unicode.
		// Use the immutable intent key and verify it again after taking the lock.
		var raw []byte
		raw, _, err = readPrivateRecord(dir, name)
		if err == nil {
			var record Record
			record, err = decode(raw)
			key = record.IdempotencyKey
		}
	} else {
		err = requireAbsent(dir, name)
	}
	if err != nil {
		_ = dir.Close()
		return nil, "", err
	}

	digest := sha256.Sum256([]byte(key))
	suffix := hex.EncodeToString(digest[:])
	lock, err := acquireLock(ctx, dir, privatePrefix+"lock-"+suffix)
	if err != nil {
		_ = dir.Close()
		return nil, "", err
	}
	return &journalFile{dir: dir, lock: lock, name: name, key: key, stage: privatePrefix + "stage-" + suffix}, path, nil
}

func requireAbsent(dir *os.File, name string) error {
	var st unix.Stat_t
	err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	switch {
	case err == nil:
		return ErrExists
	case errors.Is(err, unix.ENOENT):
		return nil
	default:
		return ErrStorage
	}
}

func acquireLock(ctx context.Context, dir *os.File, name string) (*os.File, error) {
	dirFD := int(dir.Fd())
	lock, err := createPrivateFile(dirFD, name)
	var st unix.Stat_t
	if errors.Is(err, unix.EEXIST) {
		lock, st, err = openPrivateFile(dirFD, name, unix.O_RDWR)
		if err == nil && st.Nlink != 1 {
			_ = lock.Close()
			return nil, ErrUnsafeFile
		}
	}
	if err != nil {
		return nil, fileError(err)
	}
	if err := flock(ctx, int(lock.Fd())); err != nil {
		_ = lock.Close()
		return nil, err
	}
	return lock, nil
}

func flock(ctx context.Context, fd int) error {
	timer := time.NewTicker(20 * time.Millisecond)
	defer timer.Stop()
	for ctx.Err() == nil {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		switch {
		case err == nil:
			return ctx.Err()
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EWOULDBLOCK), errors.Is(err, unix.EAGAIN):
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
			}
		default:
			return ErrStorage
		}
	}
	return ctx.Err()
}

func (f *journalFile) read() ([]byte, error) {
	raw, st, err := readPrivateRecord(f.dir, f.name)
	if err != nil {
		return nil, err
	}
	if err := f.recoverPublishedStage(st); err != nil {
		return nil, err
	}
	return raw, nil
}

func readPrivateRecord(dir *os.File, name string) ([]byte, unix.Stat_t, error) {
	file, st, err := openPrivateFile(int(dir.Fd()), name, unix.O_RDONLY)
	if err != nil {
		return nil, st, fileError(err)
	}
	defer file.Close()
	if st.Nlink > 2 {
		return nil, st, ErrUnsafeFile
	}
	if st.Size > maxRecordBytes {
		return nil, st, ErrInvalidRecord
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxRecordBytes+1))
	if err != nil {
		return nil, st, ErrStorage
	}
	if len(raw) > maxRecordBytes {
		return nil, st, ErrInvalidRecord
	}
	return raw, st, nil
}

// A process can exit after linking a new record but before dropping the
// staging name. Accept only that private second link under the same lock.
func (f *journalFile) recoverPublishedStage(st unix.Stat_t) error {
	if st.Nlink == 1 {
		return nil
	}
	dirFD := int(f.dir.Fd())
	var stage unix.Stat_t
	if st.Nlink != 2 || unix.Fstatat(dirFD, f.stage, &stage, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		!trustedFile(stage) || stage.Dev != st.Dev || stage.Ino != st.Ino {
		return ErrUnsafeFile
	}
	if unix.Unlinkat(dirFD, f.stage, 0) != nil || f.dir.Sync() != nil {
		return ErrStorage
	}
	return nil
}

func (f *journalFile) put(ctx context.Context, raw, previous []byte) error {
	dirFD := int(f.dir.Fd())
	if previous != nil {
		current, err := f.read()
		if err != nil {
			return err
		}
		if !bytes.Equal(current, previous) {
			return ErrStorage
		}
	}
	if err := f.clearUnpublishedStage(); err != nil {
		return err
	}
	stage, err := createPrivateFile(dirFD, f.stage)
	if err != nil {
		return fileError(err)
	}
	defer unix.Unlinkat(dirFD, f.stage, 0)
	_, writeErr := stage.Write(raw)
	if writeErr == nil {
		writeErr = stage.Sync()
	}
	closeErr := stage.Close()
	if writeErr != nil || closeErr != nil || f.dir.Sync() != nil {
		return ErrStorage
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	if previous == nil {
		// A hard link publishes a complete, synced file without replacing an
		// existing path, even when another program races with the CLI.
		err := unix.Linkat(dirFD, f.stage, dirFD, f.name, 0)
		if errors.Is(err, unix.EEXIST) {
			return ErrExists
		}
		if err != nil || unix.Unlinkat(dirFD, f.stage, 0) != nil {
			return ErrStorage
		}
	} else if unix.Renameat(dirFD, f.stage, dirFD, f.name) != nil {
		return ErrStorage
	}
	if f.dir.Sync() != nil {
		return ErrStorage
	}
	return nil
}

func (f *journalFile) clearUnpublishedStage() error {
	dirFD := int(f.dir.Fd())
	var st unix.Stat_t
	err := unix.Fstatat(dirFD, f.stage, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return ErrStorage
	}
	if !trustedFile(st) || st.Nlink != 1 {
		return ErrUnsafeFile
	}
	if unix.Unlinkat(dirFD, f.stage, 0) != nil {
		return ErrStorage
	}
	return nil
}

func (f *journalFile) close() error {
	lockErr := f.lock.Close()
	dirErr := f.dir.Close()
	if lockErr != nil || dirErr != nil {
		return ErrStorage
	}
	return nil
}

func trustedFile(st unix.Stat_t) bool {
	mode := st.Mode & 07777
	return st.Mode&unix.S_IFMT == unix.S_IFREG && int(st.Uid) == os.Geteuid() && (mode == 0400 || mode == 0600)
}

func openPrivateFile(dirFD int, name string, mode int) (*os.File, unix.Stat_t, error) {
	var before unix.Stat_t
	if err := unix.Fstatat(dirFD, name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, before, err
	}
	if !trustedFile(before) {
		return nil, before, ErrUnsafeFile
	}
	fd, err := unix.Openat(dirFD, name, mode|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, before, err
	}
	var actual unix.Stat_t
	if unix.Fstat(fd, &actual) != nil || !trustedFile(actual) {
		_ = unix.Close(fd)
		return nil, actual, ErrUnsafeFile
	}
	return os.NewFile(uintptr(fd), "iori-intent"), actual, nil
}

func createPrivateFile(dirFD int, name string) (*os.File, error) {
	fd, err := unix.Openat(dirFD, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "iori-intent")
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		_ = unix.Unlinkat(dirFD, name, 0)
		return nil, ErrStorage
	}
	return file, nil
}

func fileError(err error) error {
	switch {
	case errors.Is(err, unix.ENOENT):
		return ErrNotFound
	case errors.Is(err, ErrUnsafeFile), errors.Is(err, unix.ELOOP), errors.Is(err, unix.EACCES):
		return ErrUnsafeFile
	default:
		return ErrStorage
	}
}

func defaultLocation() (*os.File, string, error) {
	ioriDir, path, err := ioriStateDirectory(true)
	if err != nil {
		return nil, "", err
	}
	defer ioriDir.Close()
	name, err := uuid.NewRandom()
	if err != nil {
		return nil, "", ErrStorage
	}
	intents, err := ensurePrivateSubdir(ioriDir, "intents")
	if err != nil {
		return nil, "", err
	}
	return intents, filepath.Join(path, "intents", name.String()+".json"), nil
}

func ioriStateDirectory(create bool) (*os.File, string, error) {
	state := os.Getenv("XDG_STATE_HOME")
	if state == "" {
		home, err := os.UserHomeDir()
		if err != nil || !filepath.IsAbs(home) {
			return nil, "", ErrStorage
		}
		state = filepath.Join(home, ".local", "state")
	}
	state = filepath.Clean(state)
	if !validAbsolutePath(state) {
		return nil, "", ErrUnsafeFile
	}
	path := filepath.Join(state, "iori")
	if !create {
		dir, err := trustedfile.OpenDirectory(path)
		if err != nil {
			return nil, "", ErrIntegrity
		}
		if !trustedDirectory(dir, true) {
			_ = dir.Close()
			return nil, "", ErrUnsafeFile
		}
		return dir, path, nil
	}
	base, err := ensureStateHome(state)
	if err != nil {
		return nil, "", err
	}
	defer base.Close()
	if !trustedDirectory(base, false) {
		return nil, "", ErrUnsafeFile
	}
	dir, err := ensurePrivateSubdir(base, "iori")
	if err != nil {
		return nil, "", err
	}
	return dir, path, nil
}

func loadVaultKey(ctx context.Context, create bool) ([vaultKeySize]byte, error) {
	var key [vaultKeySize]byte
	if err := ctx.Err(); err != nil {
		return key, err
	}
	dir, _, err := ioriStateDirectory(create)
	if err != nil {
		return key, err
	}
	defer dir.Close()
	lock, err := acquireLock(ctx, dir, vaultKeyName+".lock")
	if err != nil {
		return key, err
	}
	defer lock.Close()
	file := journalFile{dir: dir, name: vaultKeyName, stage: vaultKeyName + ".stage"}
	raw, err := file.read()
	defer clear(raw)
	if errors.Is(err, ErrNotFound) && create {
		rand.Read(key[:])
		if err := file.put(ctx, key[:], nil); err != nil {
			clear(key[:])
			return key, err
		}
		return key, nil
	}
	if err != nil || len(raw) != len(key) {
		return key, ErrIntegrity
	}
	copy(key[:], raw)
	return key, nil
}

func ensureStateHome(path string) (*os.File, error) {
	if dir, err := trustedfile.OpenDirectory(path); err == nil {
		return dir, nil
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		// Retry once if another process just created this directory.
		if dir, err := trustedfile.OpenDirectory(path); err == nil {
			return dir, nil
		}
		return nil, ErrUnsafeFile
	}
	parentPath := filepath.Dir(path)
	if parentPath == path {
		return nil, ErrUnsafeFile
	}
	parent, err := ensureStateHome(parentPath)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	return ensurePrivateSubdir(parent, filepath.Base(path))
}

func ensurePrivateSubdir(parent *os.File, name string) (*os.File, error) {
	fd := int(parent.Fd())
	if err := unix.Mkdirat(fd, name, 0700); err == nil {
		if unix.Fchmodat(fd, name, 0700, 0) != nil {
			return nil, ErrStorage
		}
	} else if !errors.Is(err, unix.EEXIST) {
		return nil, ErrStorage
	}
	dirFD, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fileError(err)
	}
	dir := os.NewFile(uintptr(dirFD), "iori-intent-directory")
	if !trustedDirectory(dir, true) {
		_ = dir.Close()
		return nil, ErrUnsafeFile
	}
	if parent.Sync() != nil {
		_ = dir.Close()
		return nil, ErrStorage
	}
	return dir, nil
}

func trustedDirectory(dir *os.File, private bool) bool {
	var st unix.Stat_t
	return unix.Fstat(int(dir.Fd()), &st) == nil && int(st.Uid) == os.Geteuid() &&
		st.Mode&0022 == 0 && (!private || st.Mode&0077 == 0)
}
