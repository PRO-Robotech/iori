// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliintent

import (
	"bytes"
	"context"
	"crypto/hmac"
	"sync"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// Journal holds the sibling lock across a load, its authorized operation and
// the recording of the outcome. Close releases the lock.
type Journal struct {
	mu       sync.Mutex
	path     string
	file     *journalFile
	record   Record
	original []byte
	vaultKey [vaultKeySize]byte
}

// Create publishes a new private journal exclusively. An empty path selects a
// new filename in the Iori state directory. The caller owns the returned lock.
func Create(ctx context.Context, path string, intent Intent) (*Journal, error) {
	if intent.Version != formatVersion {
		return nil, ErrInvalidRecord
	}
	return create(ctx, path, intent, [vaultKeySize]byte{})
}

func create(ctx context.Context, path string, intent Intent, vaultKey [vaultKeySize]byte) (*Journal, error) {
	return createRecord(ctx, path, Record{Intent: intent}, vaultKey)
}

func createRecord(ctx context.Context, path string, record Record, vaultKey [vaultKeySize]byte) (*Journal, error) {
	record = record.clone()
	if err := record.sign(vaultKey); err != nil {
		return nil, err
	}
	raw, err := encode(record)
	if err != nil {
		return nil, err
	}
	file, resolved, err := lockJournal(ctx, path, record.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	if err := file.put(ctx, raw, nil); err != nil {
		_ = file.close()
		return nil, err
	}
	return &Journal{path: resolved, file: file, record: record, original: raw, vaultKey: vaultKey}, nil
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
	var key [vaultKeySize]byte
	if record.Version == vaultVersion {
		key, err = loadVaultKey(ctx, false)
		if err == nil {
			var mac string
			mac, err = record.vaultMAC(key)
			if err == nil && !hmac.Equal([]byte(mac), []byte(record.RecordHMAC)) {
				err = ErrIntegrity
			}
		}
		if err != nil {
			clear(key[:])
			_ = file.close()
			return nil, err
		}
	}
	defer clear(key[:])
	return &Journal{path: resolved, file: file, record: record, original: raw, vaultKey: key}, nil
}

func (j *Journal) Path() string { return j.path }

// Record returns a snapshot. Its fields do not change the stored intent.
func (j *Journal) Record() Record {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.record.clone()
}

// CheckVaultBody verifies the saved journal and compares the reconstructed
// bytes to the original encoded request before a Vault exchange.
func (j *Journal) CheckVaultBody(body []byte) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file == nil {
		return ErrClosed
	}
	intent := j.record.Intent
	if intent.Vault == nil || !intent.Vault.acceptsBody(body) ||
		!hmac.Equal([]byte(intent.vaultBodyMAC(j.vaultKey, body)), []byte(intent.BodyHMAC)) {
		return ErrBodyMismatch
	}
	current, err := j.file.read()
	if err != nil {
		return err
	}
	if !bytes.Equal(current, j.original) {
		return ErrIntegrity
	}
	return nil
}

// SaveReceipt persists the operation ID, validated outcome and correlation.
// A known outcome may only be confirmed again.
func (j *Journal) SaveReceipt(receipt Receipt) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.record.Version != formatVersion || !receipt.valid(j.record.Intent) {
		return ErrInvalidReceipt
	}
	return j.saveReceipt(receipt)
}

// SaveVaultReceipt validates and persists the immutable Vault operation outcome.
func (j *Journal) SaveVaultReceipt(operationID string, value *ioriv1.VaultItemMutationReceipt, requestID string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	receipt, err := j.record.vaultReceipt(operationID, value, requestID)
	if err != nil {
		return err
	}
	return j.saveReceipt(receipt)
}

func (j *Journal) saveReceipt(receipt Receipt) error {
	if j.file == nil {
		return ErrClosed
	}
	if prior := j.record.Receipt; prior != nil {
		if !prior.sameOutcome(receipt) {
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
	j.mu.Lock()
	defer j.mu.Unlock()
	if !attempt.valid(j.record.Intent) {
		return ErrInvalidAttempt
	}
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
	if err := next.sign(j.vaultKey); err != nil {
		return err
	}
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
	clear(j.vaultKey[:])
	return err
}

func (r *Record) sign(key [vaultKeySize]byte) error {
	if r.Version != vaultVersion {
		return nil
	}
	var err error
	r.RecordHMAC, err = r.vaultMAC(key)
	return err
}
