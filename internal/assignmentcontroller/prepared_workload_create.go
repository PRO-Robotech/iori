// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"path/filepath"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

// ReadPreparedWorkloadCreate reads the exact armed CREATE from a private atomic
// snapshot. It never opens the journal for writing or acquires a lock held by
// a submitting controller. The caller separately proves current Iori and
// Kubernetes authority and compares the authenticated admission request.
func ReadPreparedWorkloadCreate(ctx context.Context, directory string, key kubeobserve.PreparedWorkloadCreateKey,
) (kubeobserve.PreparedWorkloadCreate, error) {
	return JournalAccessAt(directory).ReadPreparedWorkloadCreate(ctx, key)
}

func (a JournalAccess) ReadPreparedWorkloadCreate(ctx context.Context, key kubeobserve.PreparedWorkloadCreateKey,
) (kubeobserve.PreparedWorkloadCreate, error) {
	var empty kubeobserve.PreparedWorkloadCreate
	if ctx == nil || !filepath.IsAbs(a.directory) || filepath.Clean(a.directory) != a.directory || !key.Valid() {
		return empty, errJournal
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	var prepared kubeobserve.PreparedWorkloadCreate
	if key.Kind == "Deployment" {
		raw, err := a.read(initialSlotPath(a.directory, key.Name), maxJournalBytes)
		if err != nil {
			return empty, errJournal
		}
		record, err := decodeInitialSlotRecord(raw)
		if err != nil || !record.Dispatched || record.Object != nil {
			return empty, errRecoveryRequired
		}
		prepared = record.Prepared
	} else {
		identity := kubeobserve.WorkloadIdentityKey{ClusterID: key.ClusterID, AccountID: key.Name}
		if key.Kind == "ServiceAccount" {
			identity.AccountID, identity.ApplicationID = key.Namespace, key.Name
		}
		raw, err := a.read(workloadIdentityPath(a.directory, identity), maxWorkloadIdentityEntryBytes)
		if err != nil {
			return empty, errJournal
		}
		record, err := decodeWorkloadIdentityRecord(identity, raw)
		if err != nil || record == nil || record.UID != "" {
			return empty, errRecoveryRequired
		}
		prepared = record.Prepared
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if prepared.Key != key || !prepared.ReadyAt(time.Now()) {
		return empty, errRecoveryRequired
	}
	return prepared, nil
}
