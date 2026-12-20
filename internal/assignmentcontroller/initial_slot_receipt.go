// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const initialSlotReceiptVersion = 1

// InitialSlotReceipt identifies one confirmed native creation. Dispatch intents
// and their secrets stay in the controller's private journal.
type InitialSlotReceipt struct {
	Version       int                                 `json:"version"`
	Scope         ownercontrol.Scope                  `json:"scope"`
	ComponentID   string                              `json:"componentId"`
	Generation    int64                               `json:"assignmentGeneration"`
	Revision      int64                               `json:"specRevision"`
	TargetsDigest string                              `json:"protectedTargetsDigest"`
	Native        kubeobserve.WorkloadCreationReceipt `json:"native"`
}

func initialSlotReceiptPath(dir string, scope ownercontrol.Scope) string {
	return filepath.Join(dir, scope.Address.EnvironmentID+"-initial-slot-receipt.json")
}

func (j *Journal) publishInitialSlotReceipt(receipt InitialSlotReceipt) error {
	raw, err := json.Marshal(receipt)
	if err != nil {
		return errJournal
	}
	path := initialSlotReceiptPath(j.directory, receipt.Scope)
	saved, err := j.read(path, maxJournalBytes)
	if err == nil {
		if !bytes.Equal(saved, raw) {
			return errRecoveryRequired
		}
		return j.syncDirectory()
	} else if errors.Is(err, trustedfile.ErrUnsafe) {
		return errRecoveryRequired
	} else if !errors.Is(err, os.ErrNotExist) {
		return errJournal
	}
	if err := j.write(path, raw); err != nil {
		return errJournal
	}
	return nil
}

// ReadInitialSlotReceipt allows owner binding for its exact scope and component.
// A newer revision of the same generation still uses the original native slot.
func ReadInitialSlotReceipt(dir string, scope ownercontrol.Scope, component string, current workloadfence.Pair) (kubeobserve.WorkloadCreationReceipt, error) {
	return JournalAccessAt(dir).ReadInitialSlotReceipt(scope, component, current)
}

func (a JournalAccess) ReadInitialSlotReceipt(scope ownercontrol.Scope, component string, current workloadfence.Pair) (kubeobserve.WorkloadCreationReceipt, error) {
	var unavailable kubeobserve.WorkloadCreationReceipt
	if !filepath.IsAbs(a.directory) || filepath.Clean(a.directory) != a.directory || !jwsv1.ValidEnvironmentID(scope.Address.EnvironmentID) {
		return unavailable, errInitialSlotEnrollment
	}
	raw, err := a.read(initialSlotReceiptPath(a.directory, scope), maxJournalBytes)
	if err != nil {
		return unavailable, workloadfence.ErrUnavailable
	}
	var receipt InitialSlotReceipt
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return unavailable, errRecoveryRequired
	}
	native := receipt.Native
	slot := native.Object
	if receipt.Version != initialSlotReceiptVersion || receipt.Scope != scope || receipt.ComponentID != component ||
		receipt.Generation != 1 || receipt.Generation != current.Generation ||
		receipt.Revision <= 0 || receipt.Revision > current.Revision || receipt.TargetsDigest != current.TargetsDigest ||
		!digestPattern.MatchString(receipt.TargetsDigest) || !digestPattern.MatchString(native.Marker) ||
		!jwsv1.ValidJTI(native.AuditID) || !jwsv1.ValidID(native.ServiceAccountUID) || slot.Namespace != scope.Address.AccountID ||
		!jwsv1.ValidID(slot.ClusterID) || !jwsv1.ValidID(slot.NamespaceUID) || !jwsv1.ValidID(slot.Name) || !jwsv1.ValidID(slot.UID) {
		return unavailable, errRecoveryRequired
	}
	encoded, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(encoded, raw) {
		return unavailable, errRecoveryRequired
	}
	return native, nil
}
