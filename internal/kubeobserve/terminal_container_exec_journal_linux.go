// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// RecordTerminalContainerExec commits the observer's terminal proof once in
// the journal that authorized its CREATE. Any commit failure closes the epoch
// before an HTTP reader can accept an ambiguous record.
func (j *ManifestBirthJournal) RecordTerminalContainerExec(ctx context.Context, proof TerminalContainerExec) error {
	key := proof.Birth.Key
	if key.Scope != j.scope || !proof.valid() {
		return ErrRuntimeConfig
	}
	raw, err := encodeBirthJournalRecord(proof)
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
	birth, err := j.readManifestBirthLocked(key)
	if err != nil || birth != proof.Birth {
		return ErrRuntimeUnavailable
	}
	if err := j.writeRecord(j.dir, terminalContainerExecFile(key), raw); err != nil {
		_ = j.closeLocked()
		return ErrRuntimeUnavailable
	}
	if !j.current(ctx) {
		_ = j.closeLocked()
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
	j.mu.RLock()
	defer j.mu.RUnlock()
	ctx, cancel := context.WithTimeout(ctx, j.runtime.Timeout)
	defer cancel()
	if !j.current(ctx) {
		return TerminalContainerExec{}, ErrRuntimeUnavailable
	}
	birth, err := j.readManifestBirthLocked(key)
	if err != nil {
		return TerminalContainerExec{}, ErrRuntimeUnavailable
	}
	raw, err := readBirthJournalFile(j.dir, terminalContainerExecFile(key))
	var proof TerminalContainerExec
	if err != nil || !jwsv1.DecodeCanonical(raw, &proof) || !proof.valid() || proof.Birth != birth || !j.current(ctx) {
		return TerminalContainerExec{}, ErrRuntimeUnavailable
	}
	return proof, nil
}

func terminalContainerExecFile(key ManifestBirthKey) string {
	return key.ContainerID + ".exec-terminal.json"
}
