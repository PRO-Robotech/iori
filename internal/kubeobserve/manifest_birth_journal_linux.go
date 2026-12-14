// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"
	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

// ManifestBirthJournal is held by the node process that guards CREATE and
// Start. The same process serves the read-only mTLS endpoint. The journal
// owns one epoch until Close and cannot reopen it after a process exit.
type ManifestBirthJournal struct {
	mu          sync.RWMutex
	dir         *os.File
	scope       ManifestBirthScope
	runtime     RuntimeConfig
	writeRecord func(*os.File, string, []byte) error

	terminalMu          sync.RWMutex
	terminalFailed      bool
	writeTerminalRecord func(*os.File, string, []byte) error
}

// OpenManifestBirthJournal consumes a new epoch in a private directory on
// a local filesystem supporting durable non-replacing rename. The directory
// must have been provisioned on the node. Existing epochs remain closed even
// when the containerd process survived the loss of the CREATE authority.
func OpenManifestBirthJournal(ctx context.Context, path string, scope ManifestBirthScope, runtime RuntimeConfig) (*ManifestBirthJournal, error) {
	if !scope.valid() {
		return nil, fmt.Errorf("%w: invalid CREATE journal scope", ErrRuntimeConfig)
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, fmt.Errorf("%w: invalid CREATE journal directory path", ErrRuntimeConfig)
	}
	if !filepath.IsAbs(runtime.Socket) || filepath.Clean(runtime.Socket) != runtime.Socket || runtime.Socket == "/" ||
		!visibleASCII(runtime.Socket, 107) || runtime.Timeout <= 0 || runtime.Timeout > maxTimeout ||
		(runtime.Incarnation != "" && runtime.Incarnation != scope.RuntimeIncarnation) {
		return nil, fmt.Errorf("%w: invalid CREATE journal runtime pin", ErrRuntimeConfig)
	}
	dir, err := trustedfile.OpenDirectory(path)
	if err != nil {
		return nil, fmt.Errorf("%w: untrusted CREATE journal directory", ErrRuntimeConfig)
	}
	journal := &ManifestBirthJournal{dir: dir, scope: scope, runtime: runtime,
		writeRecord: commitBirthJournalFile, writeTerminalRecord: commitBirthJournalFile}
	journal.runtime.Incarnation = scope.RuntimeIncarnation
	if !privateBirthJournalDirectory(dir) {
		_ = dir.Close()
		return nil, fmt.Errorf("%w: CREATE journal directory must be owned by its process with mode 0700", ErrRuntimeConfig)
	}
	if entries, err := dir.Readdirnames(1); len(entries) != 0 || !errors.Is(err, io.EOF) {
		_ = dir.Close()
		return nil, ErrRuntimeUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, runtime.Timeout)
	defer cancel()
	raw, err := encodeBirthJournalRecord(scope)
	if err != nil || !journal.current(ctx) || journal.writeRecord(dir, "epoch.json", raw) != nil || !journal.current(ctx) {
		_ = dir.Close()
		return nil, ErrRuntimeUnavailable
	}
	return journal, nil
}

func privateBirthJournalDirectory(dir *os.File) bool {
	var stat unix.Stat_t
	return unix.Fstat(int(dir.Fd()), &stat) == nil && stat.Mode == unix.S_IFDIR|0700 && stat.Uid == uint32(os.Geteuid())
}

// RecordCreatedContainer captures and persists the descriptor while the node
// authority still holds exclusive CREATE, image metadata and lifecycle
// access. namespaceUID comes from the trusted Kubernetes API. The caller may
// release the Start gate only after this method succeeds.
func (j *ManifestBirthJournal) RecordCreatedContainer(ctx context.Context, reader *ContainerdMetadataReader,
	created CreatedContainerIdentity, namespaceUID UID, expected ExpectedImageConfig,
) (ManifestBirth, error) {
	key := ManifestBirthKey{Scope: j.scope, NamespaceUID: namespaceUID, PodUID: created.Pod.UID,
		SandboxID: created.SandboxID, ContainerName: created.ContainerName, ContainerID: created.ContainerID, Attempt: created.Attempt}
	if reader == nil || reader.config != j.runtime || !key.valid() {
		return ManifestBirth{}, ErrRuntimeConfig
	}
	ctx, cancel := context.WithTimeout(ctx, j.runtime.Timeout)
	defer cancel()
	native, err := reader.ObserveCreated(ctx, created, expected)
	if err != nil {
		return ManifestBirth{}, err
	}
	birth := ManifestBirth{Key: key, ImageReference: native.ImageReference, ManifestDigest: native.ManifestDigest,
		ManifestMediaType: native.ManifestMediaType, ManifestSize: native.ManifestSize, ConfigDigest: native.ConfigDigest,
		ContainerCreatedAt: native.ContainerCreatedAt.UTC(), RecordedAt: time.Now().UTC()}
	if err := j.recordManifestBirth(ctx, birth); err != nil {
		// A guarded retry after an uncertain write must preserve its first
		// durable timestamp, after the current CREATE fields agree exactly.
		stored, readErr := j.ReadManifestBirth(ctx, key)
		birth.RecordedAt = stored.RecordedAt
		if readErr != nil || birth != stored {
			return ManifestBirth{}, err
		}
	}
	return birth, nil
}

// One physical ID can only repeat identical evidence, including its original timestamp.
func (j *ManifestBirthJournal) recordManifestBirth(ctx context.Context, birth ManifestBirth) error {
	if birth.Key.Scope != j.scope || !birth.valid() || birth.RecordedAt.After(time.Now()) {
		return ErrRuntimeConfig
	}
	birth.ContainerCreatedAt = birth.ContainerCreatedAt.UTC()
	birth.RecordedAt = birth.RecordedAt.UTC()
	raw, err := encodeBirthJournalRecord(birth)
	if err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, j.runtime.Timeout)
	defer cancel()
	if !j.current(ctx) {
		return ErrRuntimeUnavailable
	}
	name := birth.Key.ContainerID + ".json"
	if err := j.writeRecord(j.dir, name, raw); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			// A writeback or rename error may leave a visible filename even
			// though no durable record was acknowledged. Retire the epoch
			// before any reader can accept that file.
			_ = j.closeLocked()
			return ErrRuntimeUnavailable
		}
		stored, readErr := readBirthJournalFile(j.dir, name)
		if readErr != nil || !bytes.Equal(stored, raw) {
			return ErrRuntimeUnavailable
		}
	}
	if !j.current(ctx) {
		return ErrRuntimeUnavailable
	}
	return nil
}

func (j *ManifestBirthJournal) ReadManifestBirth(ctx context.Context, key ManifestBirthKey) (ManifestBirth, error) {
	if !key.valid() || key.Scope != j.scope {
		return ManifestBirth{}, ErrRuntimeConfig
	}
	j.mu.RLock()
	defer j.mu.RUnlock()
	ctx, cancel := context.WithTimeout(ctx, j.runtime.Timeout)
	defer cancel()
	if !j.current(ctx) {
		return ManifestBirth{}, ErrRuntimeUnavailable
	}
	birth, err := readManifestBirthFile(j.dir, key)
	if err != nil || !j.current(ctx) {
		return ManifestBirth{}, ErrRuntimeUnavailable
	}
	return birth, nil
}

func readManifestBirthFile(dir *os.File, key ManifestBirthKey) (ManifestBirth, error) {
	raw, err := readBirthJournalFile(dir, key.ContainerID+".json")
	var birth ManifestBirth
	if err != nil || !jwsv1.DecodeCanonical(raw, &birth) || !birth.valid() || birth.Key != key ||
		birth.RecordedAt.After(time.Now()) {
		return ManifestBirth{}, ErrRuntimeUnavailable
	}
	return birth, nil
}

func (j *ManifestBirthJournal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.closeLocked()
}

// Active reports whether the writer still owns the epoch. Closing the journal
// on ambiguous persistence permanently retires it.
func (j *ManifestBirthJournal) Active() bool {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return j.dir != nil
}

func (j *ManifestBirthJournal) closeLocked() error {
	if j.dir == nil {
		return nil
	}
	err := j.dir.Close()
	j.dir = nil
	return err
}

func (j *ManifestBirthJournal) current(ctx context.Context) bool {
	if j.dir == nil || ctx.Err() != nil {
		return false
	}
	_, err := RuntimeIncarnation(ctx, j.runtime)
	return err == nil
}

func encodeBirthJournalRecord(record any) ([]byte, error) {
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > maxBirthMessage {
		return nil, ErrRuntimeConfig
	}
	canonical, err := jcs.Transform(raw)
	if err != nil || len(canonical) == 0 || len(canonical) > maxBirthMessage {
		return nil, ErrRuntimeConfig
	}
	return canonical, nil
}

func commitBirthJournalFile(dir *os.File, name string, raw []byte) error {
	if err := publishBirthJournalFile(dir, name, raw); err != nil {
		return err
	}
	return dir.Sync()
}

func publishBirthJournalFile(dir *os.File, name string, raw []byte) error {
	dirFD := int(dir.Fd())
	stage := ".create-" + uuid.NewString()
	fd, err := unix.Openat(dirFD, stage, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(dirFD, stage, 0)
	file := os.NewFile(uintptr(fd), "iori-create-record")
	err = file.Chmod(0600)
	if err == nil {
		_, err = file.Write(raw)
	}
	if err == nil {
		err = file.Sync()
	}
	err = errors.Join(err, file.Close())
	if err != nil {
		return err
	}
	return unix.Renameat2(dirFD, stage, dirFD, name, unix.RENAME_NOREPLACE)
}

func readBirthJournalFile(dir *os.File, name string) ([]byte, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "iori-create-record")
	defer file.Close()
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode != unix.S_IFREG|0600 || int(stat.Uid) != os.Geteuid() ||
		stat.Nlink != 1 || stat.Size <= 0 || stat.Size > maxBirthMessage {
		return nil, ErrRuntimeUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxBirthMessage+1))
	if err != nil || int64(len(raw)) != stat.Size {
		return nil, ErrRuntimeUnavailable
	}
	return raw, nil
}
