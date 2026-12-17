// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const (
	workloadIdentityJournalVersion = 1
	maxWorkloadIdentityEntryBytes  = 8 << 10
)

var workloadIdentityAccountName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

var _ kubeobserve.WorkloadIdentityJournal = (*Journal)(nil)

type workloadIdentityJournalEntry struct {
	Version int                                 `json:"version"`
	Key     kubeobserve.WorkloadIdentityKey     `json:"key"`
	Record  *kubeobserve.WorkloadIdentityRecord `json:"record"`
}

// LoadWorkloadIdentity loads one exact native creation record while the
// controller's process lock is held. A released reservation reads as absent.
func (j *Journal) LoadWorkloadIdentity(ctx context.Context, key kubeobserve.WorkloadIdentityKey) (*kubeobserve.WorkloadIdentityRecord, error) {
	if !validWorkloadIdentityKey(key) {
		return nil, errRecoveryRequired
	}
	if err := j.lockWorkloadIdentity(ctx); err != nil {
		return nil, err
	}
	defer j.unlockWorkloadIdentity()
	record, err := j.readWorkloadIdentity(key)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return record, nil
}

// CompareAndSwapWorkloadIdentity reserves a CREATE, confirms its UID or
// releases an unsent or definitively excluded attempt. A confirmed receipt is
// immutable. Once started, a local write is carried through to its durability
// result even if the request context is canceled.
func (j *Journal) CompareAndSwapWorkloadIdentity(ctx context.Context, key kubeobserve.WorkloadIdentityKey,
	previous, next *kubeobserve.WorkloadIdentityRecord,
) (bool, error) {
	if !validWorkloadIdentityKey(key) || !validWorkloadIdentityTransition(key, previous, next) {
		return false, errRecoveryRequired
	}
	if err := j.lockWorkloadIdentity(ctx); err != nil {
		return false, err
	}
	defer j.unlockWorkloadIdentity()
	current, err := j.readWorkloadIdentity(key)
	if err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if (current == nil) != (previous == nil) || (current != nil && *current != *previous) {
		return false, nil
	}
	// A release retains the exact key with a null record. Use the same durable
	// atomic replacement for release, reserve and complete.
	entry := workloadIdentityJournalEntry{Version: workloadIdentityJournalVersion, Key: key, Record: next}
	raw, err := json.Marshal(entry)
	if err != nil || len(raw) > maxWorkloadIdentityEntryBytes {
		return false, errJournal
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := trustedfile.WritePrivate(j.workloadIdentityPath(key), raw); err != nil {
		return false, errJournal
	}
	return true, nil
}

func (j *Journal) lockWorkloadIdentity(ctx context.Context) error {
	if j == nil || j.workloadIdentities == nil || ctx == nil {
		return errJournal
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case j.workloadIdentities <- struct{}{}:
	}
	if err := ctx.Err(); err != nil {
		j.unlockWorkloadIdentity()
		return err
	}
	if j.lock != nil {
		locked, lockErr := j.lock.Stat()
		current, pathErr := os.Lstat(filepath.Join(j.directory, j.lock.Name()))
		if lockErr == nil && pathErr == nil && os.SameFile(locked, current) {
			return nil
		}
	}
	// A replaced state directory is not covered by the held process flock.
	j.unlockWorkloadIdentity()
	return errJournal
}

func (j *Journal) unlockWorkloadIdentity() { <-j.workloadIdentities }

func (j *Journal) readWorkloadIdentity(key kubeobserve.WorkloadIdentityKey) (*kubeobserve.WorkloadIdentityRecord, error) {
	path := j.workloadIdentityPath(key)
	if _, err := os.Lstat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, j.syncDirectory()
		}
		return nil, errJournal
	}
	raw, err := trustedfile.Read(path, maxWorkloadIdentityEntryBytes, true)
	if err != nil {
		return nil, errJournal
	}
	record, err := decodeWorkloadIdentityRecord(key, raw)
	if err != nil {
		return nil, err
	}
	// A previous atomic rename may have been visible before its fsync was
	// acknowledged. Confirm durability before handing the record to a caller.
	if err := j.syncDirectory(); err != nil {
		return nil, err
	}
	return record, nil
}

func decodeWorkloadIdentityRecord(key kubeobserve.WorkloadIdentityKey, raw []byte) (*kubeobserve.WorkloadIdentityRecord, error) {
	var entry workloadIdentityJournalEntry
	if json.Unmarshal(raw, &entry) != nil || entry.Version != workloadIdentityJournalVersion || entry.Key != key ||
		(entry.Record != nil && !validWorkloadIdentityRecord(key, *entry.Record)) {
		return nil, errRecoveryRequired
	}
	canonical, err := json.Marshal(entry)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, errRecoveryRequired
	}
	return entry.Record, nil
}

func (j *Journal) workloadIdentityPath(key kubeobserve.WorkloadIdentityKey) string {
	return workloadIdentityPath(j.directory, key)
}

func workloadIdentityPath(directory string, key kubeobserve.WorkloadIdentityKey) string {
	material := "iori/workload-identity-journal/v1\x00" + key.ClusterID + "\x00" + key.AccountID + "\x00" + key.ApplicationID
	name := fmt.Sprintf("workload-identity-%x.json", sha256.Sum256([]byte(material)))
	return filepath.Join(directory, name)
}

func validWorkloadIdentityKey(key kubeobserve.WorkloadIdentityKey) bool {
	return jwsv1.ValidID(key.ClusterID) && workloadIdentityAccountName.MatchString(key.AccountID) &&
		(key.ApplicationID == "" || jwsv1.ValidApplicationID(key.ApplicationID))
}

func validWorkloadIdentityRecord(key kubeobserve.WorkloadIdentityKey, record kubeobserve.WorkloadIdentityRecord) bool {
	if !digestPattern.MatchString(record.Binding) || !digestPattern.MatchString(record.Marker) ||
		!jwsv1.ValidJTI(record.AuditID) || (record.UID != "" && !jwsv1.ValidID(string(record.UID))) {
		return false
	}
	prepared := record.Prepared
	if prepared == (kubeobserve.PreparedWorkloadCreate{}) {
		return !record.AdmissionRequired
	}
	if prepared.Key.ClusterID != key.ClusterID || prepared.Key.Marker != record.Marker || prepared.AuditID != record.AuditID ||
		prepared.Scope.Address.AccountID != key.AccountID || !prepared.Valid() {
		return false
	}
	if key.ApplicationID == "" {
		return prepared.Key.Kind == "Namespace"
	}
	return prepared.Key.Kind == "ServiceAccount" && prepared.Scope.Address.ApplicationID == key.ApplicationID
}

func validWorkloadIdentityTransition(key kubeobserve.WorkloadIdentityKey, previous, next *kubeobserve.WorkloadIdentityRecord) bool {
	var empty kubeobserve.PreparedWorkloadCreate
	if previous == nil {
		return next != nil && next.UID == "" && validWorkloadIdentityRecord(key, *next)
	}
	if previous.UID != "" || !validWorkloadIdentityRecord(key, *previous) {
		return false
	}
	if next == nil {
		return true
	}
	if !validWorkloadIdentityRecord(key, *next) {
		return false
	}
	expected := *previous
	if next.UID == "" {
		expected.Prepared = next.Prepared
		return previous.Prepared == empty && next.Prepared != empty && *next == expected
	}
	expected.UID = next.UID
	return *next == expected
}
