// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliintent

import (
	"context"
	"sync"
)

// Journal holds the sibling lock across a load, its authorized operation and
// the recording of the outcome. Close releases the lock.
type Journal struct {
	mu       sync.Mutex
	path     string
	file     *journalFile
	record   Record
	original []byte
}

// Create publishes a new private journal exclusively. An empty path selects a
// new filename in the Iori state directory. The caller owns the returned lock.
func Create(ctx context.Context, path string, intent Intent) (*Journal, error) {
	record := Record{Intent: intent}.clone()
	raw, err := encode(record)
	if err != nil {
		return nil, err
	}
	file, resolved, err := lockJournal(ctx, path, intent.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	if err := file.put(ctx, raw, nil); err != nil {
		_ = file.close()
		return nil, err
	}
	return &Journal{path: resolved, file: file, record: record, original: raw}, nil
}

// Open validates the saved record while holding its sibling lock. The caller
// owns that lock until it closes the journal.
func Open(ctx context.Context, path string) (*Journal, error) {
	file, resolved, err := lockJournal(ctx, path, "")
	if err != nil {
		return nil, err
	}
	raw, err := file.read()
	if err != nil {
		_ = file.close()
		return nil, err
	}
	record, err := decode(raw)
	if err != nil {
		_ = file.close()
		return nil, err
	}
	if record.IdempotencyKey != file.key {
		_ = file.close()
		return nil, ErrStorage
	}
	return &Journal{path: resolved, file: file, record: record, original: raw}, nil
}

func (j *Journal) Path() string { return j.path }

// Record returns a snapshot. Its fields do not change the stored intent.
func (j *Journal) Record() Record {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.record.clone()
}

// SaveReceipt persists the validated operation ID, revision and correlation
// supplied by the caller. A known outcome may only be confirmed again.
func (j *Journal) SaveReceipt(receipt Receipt) error {
	if !receipt.valid() {
		return ErrInvalidReceipt
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file == nil {
		return ErrClosed
	}
	if prior := j.record.Receipt; prior != nil {
		if prior.OperationID != receipt.OperationID || prior.Revision != receipt.Revision {
			return ErrInvalidReceipt
		}
		if prior.RequestID != "" || receipt.RequestID == "" {
			return nil
		}
	}
	next := j.record
	next.Receipt = &receipt
	return j.save(next)
}

// SaveAttempt persists only a validated correlation and the allowlisted
// conflict from an unconfirmed attempt. An established receipt takes priority.
func (j *Journal) SaveAttempt(attempt Attempt) error {
	if !attempt.valid() {
		return ErrInvalidAttempt
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file == nil {
		return ErrClosed
	}
	if j.record.Receipt != nil {
		return nil
	}
	if prior := j.record.Attempt; prior != nil && (*prior == attempt || (prior.Conflict != "" && attempt.Conflict == "")) {
		return nil
	}
	next := j.record
	next.Attempt = &attempt
	return j.save(next)
}

func (j *Journal) save(next Record) error {
	raw, err := encode(next)
	if err != nil {
		return err
	}
	// A confirmed server operation remains recoverable even if the user has
	// interrupted the original network request or the command's wait.
	if err := j.file.put(context.Background(), raw, j.original); err != nil {
		return err
	}
	j.record = next
	j.original = raw
	return nil
}

func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file == nil {
		return nil
	}
	err := j.file.close()
	j.file = nil
	return err
}
