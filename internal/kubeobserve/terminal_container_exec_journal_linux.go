// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"os"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// RecordTerminalContainerExec persists the accepted Job Start proof once in
// the journal of its CREATE. A failed commit closes terminal evidence for this
// epoch. The CREATE journal and live guard have their own lifecycle.
func (j *ManifestBirthJournal) RecordTerminalContainerExec(ctx context.Context, proof TerminalContainerExec) error {
	key := proof.Birth.Key
	if key.Scope != j.scope || !proof.valid() {
		return ErrRuntimeConfig
	}
	raw, err := encodeBirthJournalRecord(proof)
	if err != nil {
		return err
	}
	j.terminalMu.Lock()
	defer j.terminalMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, j.runtime.Timeout)
	defer cancel()
	dir, err := j.openTerminalDirectory(ctx)
	if err != nil {
		return err
	}
	defer dir.Close()
	birth, err := readManifestBirthFile(dir, key)
	if err != nil || birth != proof.Birth {
		return ErrRuntimeUnavailable
	}
	if err := j.writeTerminalRecord(dir, terminalContainerExecFile(key), raw); err != nil || !j.terminalCurrent(ctx) {
		j.terminalFailed = true
		return ErrRuntimeUnavailable
	}
	return nil
}

// ReadTerminalContainerExec requires the original current epoch and exact
// CREATE. Task and CRI object cleanup need no additional runtime operations.
func (j *ManifestBirthJournal) ReadTerminalContainerExec(ctx context.Context, key ManifestBirthKey) (TerminalContainerExec, error) {
	if !validTerminalContainerExecKey(key) || key.Scope != j.scope {
		return TerminalContainerExec{}, ErrRuntimeConfig
	}
	j.terminalMu.RLock()
	defer j.terminalMu.RUnlock()
	ctx, cancel := context.WithTimeout(ctx, j.runtime.Timeout)
	defer cancel()
	dir, err := j.openTerminalDirectory(ctx)
	if err != nil {
		return TerminalContainerExec{}, err
	}
	defer dir.Close()
	birth, err := readManifestBirthFile(dir, key)
	if err != nil {
		return TerminalContainerExec{}, ErrRuntimeUnavailable
	}
	raw, err := readBirthJournalFile(dir, terminalContainerExecFile(key))
	var proof TerminalContainerExec
	if err != nil || !jwsv1.DecodeCanonical(raw, &proof) || !proof.valid() || proof.Birth != birth || !j.terminalCurrent(ctx) {
		return TerminalContainerExec{}, ErrRuntimeUnavailable
	}
	return proof, nil
}

func (j *ManifestBirthJournal) openTerminalDirectory(ctx context.Context) (*os.File, error) {
	if j.terminalFailed || !j.terminalCurrent(ctx) {
		return nil, ErrRuntimeUnavailable
	}
	// Copy the directory descriptor under the CREATE lock. Runtime checks,
	// file I/O and fsync then use the independent terminal lock.
	j.mu.RLock()
	defer j.mu.RUnlock()
	if j.dir == nil {
		return nil, ErrRuntimeUnavailable
	}
	fd, err := unix.FcntlInt(j.dir.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, ErrRuntimeUnavailable
	}
	return os.NewFile(uintptr(fd), "iori-terminal-exec-journal"), nil
}

func (j *ManifestBirthJournal) terminalCurrent(ctx context.Context) bool {
	if ctx.Err() != nil || !j.Active() {
		return false
	}
	_, err := RuntimeIncarnation(ctx, j.runtime)
	return err == nil && j.Active()
}

func terminalContainerExecFile(key ManifestBirthKey) string {
	return key.ContainerID + ".exec-terminal.json"
}
